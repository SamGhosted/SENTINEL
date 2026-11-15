package org.sentinel.app.radio

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.ParcelUuid
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import org.sentinel.core.FrameChunker
import org.sentinel.core.RadioEvents
import org.sentinel.core.RadioLink
import org.sentinel.core.Reassembler

/**
 * Bluetooth LE transport for the mesh (§4.1). It carries **opaque,
 * fixed-size frames** produced by the Rust core (already end-to-end
 * encrypted or signed); it never sees content in clear.
 *
 * Metadata minimization: no device name is advertised, only the service
 * UUID; link ids handed to the core are random per session (never the
 * Bluetooth address).
 *
 * Each device is both a GATT server (peers write frames to RX, it notifies
 * frames on TX) and a GATT client of the peers it discovers. Frames larger
 * than the MTU are split by [FrameChunker] (tested on the JVM).
 */
@SuppressLint("MissingPermission") // Permissions are requested by MainActivity before start().
class BleRadio(private val context: Context, private val events: RadioEvents) : RadioLink {
    companion object {
        val SERVICE: UUID = UUID.fromString("5e7a1e10-4d3c-4b8a-9f2e-6c1d0b5a3e01")
        val RX: UUID = UUID.fromString("5e7a1e11-4d3c-4b8a-9f2e-6c1d0b5a3e01")
        val TX: UUID = UUID.fromString("5e7a1e12-4d3c-4b8a-9f2e-6c1d0b5a3e01")
        val CCCD: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
        private const val MAX_LINKS = 6
    }

    private val manager = context.getSystemService(BluetoothManager::class.java)
    private val adapter get() = manager?.adapter
    private val random = SecureRandom()

    /** One radio neighbour (as client, server or both). */
    private inner class Link(val id: Long, val device: BluetoothDevice) {
        var gatt: BluetoothGatt? = null
        var remoteRx: BluetoothGattCharacteristic? = null
        var subscribedToUs = false
        var mtu = 23
        val queue = ArrayDeque<ByteArray>()
        var writing = false
        var up = false
    }

    private val links = ConcurrentHashMap<String, Link>()
    private val byId = ConcurrentHashMap<Long, Link>()
    private var server: BluetoothGattServer? = null
    private var txChar: BluetoothGattCharacteristic? = null
    private var nextFrame = 0

    private val reassembler = Reassembler()

    /**
     * The link for [device], created only while fewer than [MAX_LINKS] exist:
     * nearby devices (or one rotating its address) cannot grow the tables
     * without bound.
     */
    private fun link(device: BluetoothDevice): Link? = synchronized(links) {
        links[device.address] ?: if (links.size >= MAX_LINKS) {
            null
        } else {
            var id: Long
            do { id = random.nextLong() and Long.MAX_VALUE } while (byId.containsKey(id))
            Link(id, device).also { byId[id] = it; links[device.address] = it }
        }
    }

    private fun markUp(l: Link) {
        if (!l.up) { l.up = true; events.onNeighbourUp(l.id) }
    }

    private fun drop(l: Link) {
        l.gatt?.close()
        reassembler.forget(l.id)
        links.remove(l.device.address)
        byId.remove(l.id)
        if (l.up) events.onNeighbourDown(l.id)
    }

    fun start() {
        val a = adapter ?: return
        if (!a.isEnabled) return
        startServer()
        a.bluetoothLeAdvertiser?.startAdvertising(
            AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .setConnectable(true)
                .build(),
            AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .setIncludeTxPowerLevel(false)
                .addServiceUuid(ParcelUuid(SERVICE))
                .build(),
            advertiseCallback,
        )
        a.bluetoothLeScanner?.startScan(
            listOf(ScanFilter.Builder().setServiceUuid(ParcelUuid(SERVICE)).build()),
            ScanSettings.Builder().setScanMode(ScanSettings.SCAN_MODE_LOW_POWER).build(),
            scanCallback,
        )
    }

    fun stop() {
        adapter?.bluetoothLeScanner?.stopScan(scanCallback)
        adapter?.bluetoothLeAdvertiser?.stopAdvertising(advertiseCallback)
        links.values.toList().forEach(::drop)
        server?.close()
        server = null
    }

    private fun startServer() {
        val s = manager?.openGattServer(context, serverCallback) ?: return
        val service = BluetoothGattService(SERVICE, BluetoothGattService.SERVICE_TYPE_PRIMARY)
        service.addCharacteristic(
            BluetoothGattCharacteristic(
                RX,
                BluetoothGattCharacteristic.PROPERTY_WRITE,
                BluetoothGattCharacteristic.PERMISSION_WRITE,
            ),
        )
        val tx = BluetoothGattCharacteristic(
            TX,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ,
        )
        tx.addDescriptor(
            BluetoothGattDescriptor(CCCD, BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE),
        )
        service.addCharacteristic(tx)
        s.addService(service)
        server = s
        txChar = tx
    }

    // ---- Outgoing frames -------------------------------------------------

    override fun send(peer: Long, frame: ByteArray) {
        val l = byId[peer] ?: return
        val fid = synchronized(this) { nextFrame = (nextFrame + 1) and 0xffff; nextFrame }
        val chunks = try {
            FrameChunker.split(fid, frame, capacity = l.mtu - 3)
        } catch (e: IllegalArgumentException) {
            return // Too large for this link (tiny MTU): the mesh retries elsewhere.
        }
        synchronized(l) { chunks.forEach(l.queue::addLast) }
        pump(l)
    }

    @Suppress("DEPRECATION") // The byte-array overloads need API 33.
    private fun pump(l: Link) {
        val chunk = synchronized(l) {
            if (l.writing) return
            l.queue.removeFirstOrNull()?.also { l.writing = true } ?: return
        }
        val rx = l.remoteRx
        val g = l.gatt
        if (g != null && rx != null) {
            rx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            rx.value = chunk
            if (!g.writeCharacteristic(rx)) synchronized(l) { l.writing = false }
        } else if (l.subscribedToUs) {
            val tx = txChar ?: return
            tx.value = chunk
            if (server?.notifyCharacteristicChanged(l.device, tx, false) != true) synchronized(l) { l.writing = false }
        } else {
            synchronized(l) { l.writing = false; l.queue.clear() }
        }
    }

    private fun written(l: Link) {
        synchronized(l) { l.writing = false }
        pump(l)
    }

    // ---- Incoming chunks -------------------------------------------------

    private fun onChunk(l: Link, chunk: ByteArray) {
        val frame = reassembler.add(l.id, chunk, System.currentTimeMillis()) ?: return
        markUp(l)
        events.onFrame(l.id, frame)
    }

    // ---- Callbacks -------------------------------------------------------

    private val advertiseCallback = object : AdvertiseCallback() {}

    private val scanCallback = object : ScanCallback() {
        override fun onScanResult(type: Int, result: ScanResult) {
            val l = link(result.device) ?: return
            if (l.gatt != null) return
            l.gatt = result.device.connectGatt(context, false, clientCallback, BluetoothDevice.TRANSPORT_LE)
        }
    }

    private fun linkOf(g: BluetoothGatt): Link? = links[g.device.address]

    private val clientCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, state: Int) {
            val l = linkOf(g) ?: return
            if (state == BluetoothProfile.STATE_CONNECTED) g.requestMtu(517) else drop(l)
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            linkOf(g)?.mtu = mtu
            g.discoverServices()
        }

        @Suppress("DEPRECATION")
        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            val l = linkOf(g) ?: return
            val s = g.getService(SERVICE) ?: return drop(l)
            l.remoteRx = s.getCharacteristic(RX)
            s.getCharacteristic(TX)?.let { tx ->
                g.setCharacteristicNotification(tx, true)
                tx.getDescriptor(CCCD)?.let { d ->
                    d.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                    g.writeDescriptor(d)
                }
            }
            markUp(l)
        }

        override fun onCharacteristicWrite(g: BluetoothGatt, c: BluetoothGattCharacteristic, status: Int) {
            linkOf(g)?.let(::written)
        }

        @Deprecated("Deprecated in API 33")
        @Suppress("DEPRECATION")
        override fun onCharacteristicChanged(g: BluetoothGatt, c: BluetoothGattCharacteristic) {
            val l = linkOf(g) ?: return
            if (c.uuid == TX) onChunk(l, c.value ?: return)
        }
    }

    private val serverCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, state: Int) {
            if (state != BluetoothProfile.STATE_CONNECTED) links[device.address]?.let(::drop)
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            link(device)?.mtu = mtu
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice, requestId: Int, c: BluetoothGattCharacteristic,
            prepared: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
        ) {
            val l = link(device)
            val chunk = value?.takeIf { l != null && c.uuid == RX && offset == 0 }
            if (responseNeeded) {
                val st = if (chunk != null) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE
                server?.sendResponse(device, requestId, st, 0, null)
            }
            if (l != null && chunk != null) onChunk(l, chunk)
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice, requestId: Int, d: BluetoothGattDescriptor,
            prepared: Boolean, responseNeeded: Boolean, offset: Int, value: ByteArray?,
        ) {
            val l = link(device)
            if (l != null && d.uuid == CCCD) {
                l.subscribedToUs = value.contentEquals(BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE)
                if (l.subscribedToUs) markUp(l)
            }
            if (responseNeeded) {
                val st = if (l != null) BluetoothGatt.GATT_SUCCESS else BluetoothGatt.GATT_FAILURE
                server?.sendResponse(device, requestId, st, 0, null)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            links[device.address]?.let(::written)
        }
    }
}
