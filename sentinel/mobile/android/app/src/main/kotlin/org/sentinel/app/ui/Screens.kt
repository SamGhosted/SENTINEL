package org.sentinel.app.ui

import android.content.Intent
import android.graphics.Bitmap
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.Checkbox
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.pluralStringResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.selected
import androidx.core.graphics.createBitmap
import androidx.core.graphics.set
import androidx.core.net.toUri
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.google.zxing.BarcodeFormat
import com.google.zxing.qrcode.QRCodeWriter
import com.journeyapps.barcodescanner.ScanContract
import com.journeyapps.barcodescanner.ScanOptions
import java.text.DateFormat
import java.util.Base64
import java.util.Date
import kotlinx.coroutines.launch
import org.sentinel.app.R
import org.sentinel.app.SentinelApplication
import org.sentinel.core.ShownAlert
import org.sentinel.core.SentinelApp
import org.sentinel.core.ffi.Assistant
import org.sentinel.core.ffi.EmergencyContact
import org.sentinel.core.ffi.PlanHandle

private const val EMERGENCY_NUMBER = "112"
private val MinTouch = 48.dp

/** Root: urgency mode replaces everything with the vital actions. */
@Composable
fun SentinelRoot(sentinel: SentinelApplication) = SentinelScreens(sentinel.app, sentinel.roots.isEmpty())

/** The screens for an opened installation (`null`: the store could not be opened). */
@Composable
fun SentinelScreens(app: SentinelApp?, noRoot: Boolean) {
    if (app == null) {
        Text(stringResource(R.string.app_name) + " : stockage verrouillé", Modifier.padding(24.dp))
        return
    }
    var urgency by rememberSaveable { mutableStateOf(false) }
    if (urgency) UrgencyScreen(app) { urgency = false } else Tabs(app, noRoot) { urgency = true }
}

@Composable
private fun Tabs(app: SentinelApp, noRoot: Boolean, enterUrgency: () -> Unit) {
    var tab by rememberSaveable { mutableIntStateOf(0) }
    // Five tabs at most (bottom navigation): help, learning and the profile
    // are grouped under "More" so that every target stays large.
    val tabs = listOf(R.string.tab_alerts, R.string.tab_map, R.string.tab_messages, R.string.tab_plan, R.string.tab_more)
    Scaffold(bottomBar = {
        NavigationBar {
            tabs.forEachIndexed { i, label ->
                NavigationBarItem(selected = tab == i, onClick = { tab = i }, icon = {}, label = { Text(stringResource(label)) })
            }
        }
    }) { pad ->
        Column(Modifier.padding(pad).padding(16.dp)) {
            Button(
                onClick = enterUrgency,
                modifier = Modifier.fillMaxWidth().heightIn(min = MinTouch),
                colors = ButtonDefaults.buttonColors(containerColor = MaterialTheme.colorScheme.error),
            ) { Text(stringResource(R.string.urgency_mode)) }
            Spacer(Modifier.height(12.dp))
            when (tab) {
                0 -> AlertsScreen(app, noRoot, enterUrgency)
                1 -> MapScreen(app)
                2 -> MessagesScreen(app)
                3 -> PlanScreen(app)
                else -> MoreScreen(app)
            }
        }
    }
}

// ---- Alerts ---------------------------------------------------------------

@Composable
private fun AlertsScreen(app: SentinelApp, noRoot: Boolean, enterUrgency: () -> Unit) {
    val alerts by app.alerts.alerts.collectAsState()
    // One scrolling list, most important first: an official alert must be
    // visible without scrolling, even on a small, old phone.
    LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (app.suggestUrgency()) item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(stringResource(R.string.urgency_suggest), fontWeight = FontWeight.Bold)
                    TextButton(onClick = enterUrgency, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.urgency_enter))
                    }
                }
            }
        }
        items(alerts, key = { it.identifier }) { AlertCard(it) }
        if (alerts.isEmpty()) item { Text(stringResource(R.string.no_alert)) }
        if (noRoot) item { Text(stringResource(R.string.no_root), color = MaterialTheme.colorScheme.error) }
        item { MeshCard(app) }
    }
}

/** Mesh status and relay mode (below the battery threshold the core only relays alerts and SOS). */
@Composable
private fun MeshCard(app: SentinelApp) {
    val n by app.mesh.neighbours.collectAsState()
    val mode by app.mesh.relayMode.collectAsState()
    Card(Modifier.fillMaxWidth().padding(vertical = 8.dp)) {
        Column(Modifier.padding(12.dp)) {
            Text(pluralStringResource(R.plurals.mesh_neighbours, n, n))
            Text(stringResource(R.string.relay_mode), fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                for ((m, label) in listOf("active" to R.string.relay_active, "eco" to R.string.relay_eco, "off" to R.string.relay_off)) {
                    val selected = mode == m
                    Button(
                        onClick = { runCatching { app.mesh.setRelayMode(m) } },
                        modifier = Modifier.heightIn(min = MinTouch).semantics { this.selected = selected },
                        colors = if (selected) ButtonDefaults.buttonColors() else ButtonDefaults.outlinedButtonColors(),
                    ) { Text(stringResource(label)) }
                }
            }
        }
    }
}

@Composable
private fun AlertCard(a: ShownAlert) {
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp)) {
            // The label comes only from the core's local verdict.
            Text(
                stringResource(if (a.exercise) R.string.exercise else R.string.official),
                fontWeight = FontWeight.Bold,
                color = if (a.exercise) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.error,
            )
            Text(a.headline, style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
            Text(a.instruction)
            Text(stringResource(R.string.issuer, a.issuer), style = MaterialTheme.typography.bodySmall)
        }
    }
}

// ---- Urgency mode ---------------------------------------------------------

@Composable
private fun UrgencyScreen(app: SentinelApp, exit: () -> Unit) {
    val context = LocalContext.current
    val alerts by app.alerts.alerts.collectAsState()
    var sent by remember { mutableStateOf(false) }
    val big = Modifier.fillMaxWidth().heightIn(min = 72.dp)
    val colors = ButtonDefaults.buttonColors(containerColor = UrgencyAccent, contentColor = Color.Black)
    Column(
        Modifier.fillMaxSize().background(UrgencyBackground).padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        Text(stringResource(R.string.urgency_mode), color = UrgencyAccent, fontSize = 28.sp, fontWeight = FontWeight.Bold,
            modifier = Modifier.semantics { heading() })
        Button(onClick = {
            context.startActivity(Intent(Intent.ACTION_DIAL, "tel:$EMERGENCY_NUMBER".toUri()))
        }, modifier = big, colors = colors) { Text(stringResource(R.string.call_emergency), fontSize = 22.sp) }
        Button(onClick = { app.mesh.sendSos("SOS"); sent = true }, modifier = big, colors = colors) {
            Text(stringResource(R.string.send_sos), fontSize = 22.sp)
        }
        if (sent) Text(stringResource(R.string.sos_sent), color = Color.White, fontSize = 18.sp)
        alerts.firstOrNull { !it.exercise }?.let {
            Text(it.headline, color = Color.White, fontSize = 22.sp, fontWeight = FontWeight.Bold)
            Text(it.instruction, color = Color.White, fontSize = 20.sp)
        }
        val point = runCatching { app.device.loadPlan().meetingPoints().firstOrNull() }.getOrNull()
        if (point != null) {
            Text("${stringResource(R.string.meeting_point)} : ${point.name}", color = Color.White, fontSize = 20.sp)
        }
        Spacer(Modifier.weight(1f))
        TextButton(onClick = exit, modifier = Modifier.heightIn(min = MinTouch)) {
            Text(stringResource(R.string.urgency_exit), color = UrgencyAccent, fontSize = 18.sp)
        }
    }
}

// ---- Map (offline) --------------------------------------------------------

@Composable
private fun MapScreen(app: SentinelApp) {
    val sos by app.mesh.sos.collectAsState()
    val points = remember { runCatching { app.device.loadPlan().meetingPoints() }.getOrDefault(emptyList()) }
    val marks = points.map { Triple(it.lat, it.lon, it.name) } +
        sos.filter { !it.lat.isNaN() }.map { Triple(it.lat, it.lon, "SOS") }
    val desc = marks.joinToString { "${it.third} (${"%.4f".format(it.first)}, ${"%.4f".format(it.second)})" }
    val context = LocalContext.current
    val pack by app.packContents.collectAsState()
    val here by app.position.collectAsState()
    var highContrast by rememberSaveable { mutableStateOf(false) }
    // The pack's vector map when it has one; otherwise the simple drawing.
    val offline = remember(pack, here, points, highContrast) {
        if (!org.sentinel.app.platform.nativeMapAvailable(context)) null
        else app.offlineMap(points.map { org.sentinel.core.MapPoint(it.lat, it.lon, it.name) }, highContrast)
    }
    // One scrolling list (the map first): on a small, old phone the
    // SOS received and the reports below must stay reachable.
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        item { Text(stringResource(R.string.map_offline)) }
        if (offline != null) item {
            Column {
                org.sentinel.app.platform.OfflineMapView(offline,
                    Modifier.fillMaxWidth().height(300.dp).semantics { contentDescription = desc })
                TextButton(onClick = { highContrast = !highContrast }, modifier = Modifier.heightIn(min = MinTouch)) {
                    Text(stringResource(if (highContrast) R.string.map_normal else R.string.map_high_contrast))
                }
                Text(stringResource(R.string.map_source, offline.country), style = MaterialTheme.typography.bodySmall)
            }
        } else item {
            Canvas(Modifier.fillMaxWidth().height(220.dp).semantics { contentDescription = desc }) {
                drawRect(Color(0xFFE8EEF4))
                if (marks.isEmpty()) return@Canvas
                val lats = marks.map { it.first }
                val lons = marks.map { it.second }
                val (la0, la1) = lats.min() - 0.01 to lats.max() + 0.01
                val (lo0, lo1) = lons.min() - 0.01 to lons.max() + 0.01
                for ((lat, lon, name) in marks) {
                    val x = ((lon - lo0) / (lo1 - lo0) * size.width).toFloat()
                    val y = ((la1 - lat) / (la1 - la0) * size.height).toFloat()
                    drawCircle(if (name == "SOS") Color(0xFFB00020) else Color(0xFF0B4F8A), 14f, Offset(x, y))
                }
            }
        }
        // The same information as text, for screen readers and low vision.
        items(marks) { Text("• ${it.third}") }
        items(sos) { s -> Text("${stringResource(R.string.sos_received)} : ${s.text}", color = MaterialTheme.colorScheme.error) }
        item { CommunitySection(app, points) }
    }
}

private val communityCategories = listOf(
    "need_help" to R.string.cat_need_help, "flooding" to R.string.cat_flooding,
    "blocked_road" to R.string.cat_blocked_road, "fire_smoke" to R.string.cat_fire_smoke,
    "resources" to R.string.cat_resources, "other" to R.string.cat_other,
)

/** COMMUNITY reports nearby (always "unverified"), and a form to report. */
@Composable
private fun CommunitySection(app: SentinelApp, points: List<org.sentinel.core.ffi.PlanMeetingPoint>) {
    val reports by app.mesh.communityReports.collectAsState()
    val here by app.position.collectAsState()
    val myPosition = stringResource(R.string.community_my_position)
    // Where a report can be located: the approximate position, if known,
    // then the family's meeting points.
    val places = listOfNotNull(here?.let { Triple(myPosition, it.lat, it.lon) }) + points.map { Triple(it.name, it.lat, it.lon) }
    var category by rememberSaveable { mutableStateOf("need_help") }
    var text by rememberSaveable { mutableStateOf("") }
    var place by rememberSaveable { mutableIntStateOf(0) }
    var result by remember { mutableStateOf<Int?>(null) }
    val label = { c: String -> communityCategories.firstOrNull { it.first == c }?.second ?: R.string.cat_other }
    Column(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(stringResource(R.string.community), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
        if (reports.isEmpty()) Text(stringResource(R.string.community_none))
        for (r in reports) Card(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(8.dp)) {
                Text(stringResource(label(r.category)), fontWeight = FontWeight.Bold)
                Text(stringResource(R.string.community_unverified, r.distinctAuthors.toInt()))
            }
        }
        if (places.isEmpty()) {
            Text(stringResource(R.string.community_need_place))
        } else {
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for ((c, res) in communityCategories.take(3)) TextButton(onClick = { category = c },
                    modifier = Modifier.heightIn(min = MinTouch).semantics { selected = category == c }) {
                    Text(stringResource(res), fontWeight = if (category == c) FontWeight.Bold else FontWeight.Normal)
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                for ((c, res) in communityCategories.drop(3)) TextButton(onClick = { category = c },
                    modifier = Modifier.heightIn(min = MinTouch).semantics { selected = category == c }) {
                    Text(stringResource(res), fontWeight = if (category == c) FontWeight.Bold else FontWeight.Normal)
                }
            }
            val p = places[place.coerceIn(0, places.size - 1)]
            TextButton(onClick = { place = (place + 1) % places.size }, modifier = Modifier.heightIn(min = MinTouch)) {
                Text(stringResource(R.string.community_near, p.first))
            }
            OutlinedTextField(text, { if (it.length <= 280) text = it }, modifier = Modifier.fillMaxWidth())
            Button(onClick = {
                result = if (app.mesh.reportCommunity(category, text, p.second, p.third)) R.string.community_sent else R.string.community_refused
                text = ""
            }, modifier = Modifier.fillMaxWidth().heightIn(min = MinTouch)) { Text(stringResource(R.string.community_report)) }
            result?.let { Text(stringResource(it)) }
        }
    }
}

// ---- Messages -------------------------------------------------------------

@Composable
private fun MessagesScreen(app: SentinelApp) {
    var contacts by remember { mutableStateOf(app.contacts()) }
    var open by remember { mutableStateOf<String?>(null) }
    var showQr by remember { mutableStateOf(false) }
    var name by remember { mutableStateOf("") }
    var warning by remember { mutableStateOf(false) }
    val scan = androidx.activity.compose.rememberLauncherForActivityResult(ScanContract()) { r ->
        val text = r.contents ?: return@rememberLauncherForActivityResult
        runCatching {
            val change = app.addContact(name.ifBlank { "contact" }, Base64.getDecoder().decode(text), inPerson = true)
            warning = change.kind == "key-changed"
            contacts = app.contacts()
        }
    }
    open?.let { fp -> return Conversation(app, fp) { open = null } }
    if (warning) Text(stringResource(R.string.key_changed), color = MaterialTheme.colorScheme.error)
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(name, { name = it }, label = { Text(stringResource(R.string.contact_name)) }, modifier = Modifier.weight(1f))
        Button(onClick = { scan.launch(ScanOptions().setBeepEnabled(false).setOrientationLocked(false)) },
            modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.add_contact)) }
    }
    TextButton(onClick = { showQr = !showQr }, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.my_qr)) }
    if (showQr) QrImage(Base64.getEncoder().encodeToString(app.myCard()))
    Text(stringResource(R.string.contacts), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
    LazyColumn {
        items(contacts, key = { it.fingerprint }) { c ->
            TextButton(onClick = { open = c.fingerprint }, modifier = Modifier.fillMaxWidth().heightIn(min = MinTouch)) {
                Text("${c.handle} · ${c.verification}" + if (c.keyChangePending) " ⚠" else "")
            }
        }
    }
}

@Composable
private fun Conversation(app: SentinelApp, peer: String, back: () -> Unit) {
    val all by app.conversations.messages.collectAsState()
    var text by remember { mutableStateOf("") }
    val messages = all.filter { it.peer == peer }
    TextButton(onClick = back, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.back)) }
    Text("${stringResource(R.string.safety_number)} : ${runCatching { app.device.safetyNumberWith(peer) }.getOrDefault("—")}",
        style = MaterialTheme.typography.bodySmall)
    LazyColumn(Modifier.heightIn(max = 480.dp)) {
        items(messages, key = { it.id + it.outgoing }) { m ->
            Column(Modifier.fillMaxWidth(), horizontalAlignment = if (m.outgoing) Alignment.End else Alignment.Start) {
                Text(m.body)
                if (m.outgoing) Text(statusLabel(m.status), style = MaterialTheme.typography.bodySmall)
            }
        }
    }
    Row(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
        OutlinedTextField(text, { text = it }, label = { Text(stringResource(R.string.message_hint)) }, modifier = Modifier.weight(1f))
        Button(onClick = {
            if (text.isNotBlank()) runCatching { app.mesh.sendText(peer, text) }.onSuccess { text = "" }
        }, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.send)) }
    }
}

@Composable
private fun statusLabel(s: String) = stringResource(
    when (s) {
        "in-transit" -> R.string.status_in_transit
        "relay-acked" -> R.string.status_relay_acked
        // "Delivered" only ever comes from the recipient's signed receipt.
        "delivered" -> R.string.status_delivered
        "failed" -> R.string.status_failed
        "sent-elsewhere" -> R.string.status_sent_elsewhere
        "sent" -> R.string.status_sent
        else -> R.string.status_pending
    },
)

@Composable
private fun QrImage(text: String) {
    val bmp = remember(text) {
        val m = QRCodeWriter().encode(text, BarcodeFormat.QR_CODE, 640, 640)
        createBitmap(m.width, m.height, Bitmap.Config.RGB_565).apply {
            for (x in 0 until m.width) for (y in 0 until m.height) this[x, y] = if (m[x, y]) 0xFF000000.toInt() else -1
        }
    }
    Image(bmp.asImageBitmap(), contentDescription = stringResource(R.string.my_qr), modifier = Modifier.size(280.dp))
}

// ---- Family plan ----------------------------------------------------------

@Composable
private fun PlanScreen(app: SentinelApp) {
    val plan: PlanHandle = remember { app.device.loadPlan() }
    val now = { app.clock.now().toULong() }
    var kit by remember { mutableStateOf(plan.kit()) }
    var points by remember { mutableStateOf(plan.meetingPoints()) }
    var reminders by remember { mutableStateOf(plan.reminders(now())) }
    var item by remember { mutableStateOf("") }
    var notes by remember { mutableStateOf(plan.notes()) }
    var scenarios by remember { mutableStateOf(plan.scenarios()) }
    var hazard by remember { mutableIntStateOf(0) }
    var scenarioPoint by remember { mutableIntStateOf(-1) }
    var scenarioNote by remember { mutableStateOf("") }
    var scenarioContact by remember { mutableIntStateOf(-1) }
    var planContacts by remember { mutableStateOf(plan.contacts()) }
    var pointName by remember { mutableStateOf("") }
    var contactName by remember { mutableStateOf("") }
    var contactPhone by remember { mutableStateOf("") }
    val here by app.position.collectAsState()
    fun saved() {
        app.device.savePlan(plan); kit = plan.kit(); points = plan.meetingPoints(); reminders = plan.reminders(now())
        scenarios = plan.scenarios(); planContacts = plan.contacts()
        if (scenarioPoint >= points.size) scenarioPoint = -1
        if (scenarioContact >= planContacts.size) scenarioContact = -1
    }
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(4.dp)) {
        // Reminders first: computed on the phone, offline, from the plan.
        if (reminders.isNotEmpty()) item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(stringResource(R.string.reminders), style = MaterialTheme.typography.titleMedium,
                        modifier = Modifier.semantics { heading() })
                    for (r in reminders) Text("• " + reminderText(r.kind, kit.firstOrNull { it.id == r.item }?.label ?: hazardName(r.item ?: "")))
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        TextButton(onClick = { plan.markReviewed(now()); saved() }, modifier = Modifier.heightIn(min = MinTouch)) {
                            Text(stringResource(R.string.plan_reviewed))
                        }
                        TextButton(onClick = { plan.markDrill(now()); saved() }, modifier = Modifier.heightIn(min = MinTouch)) {
                            Text(stringResource(R.string.drill_done))
                        }
                    }
                }
            }
        }
        item { Text(stringResource(R.string.kit), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() }) }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(item, { item = it }, modifier = Modifier.weight(1f))
                Button(onClick = { if (item.isNotBlank()) runCatching { plan.addKitItem(item); item = ""; saved() } },
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.add_item)) }
            }
        }
        items(kit, key = { it.id }) { k ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Checkbox(k.done, { plan.setKitDone(k.id, it); if (it) plan.setKitChecked(k.id, now(), 0u); saved() })
                Text(k.label, Modifier.weight(1f))
                if (k.done) TextButton(onClick = { plan.setKitChecked(k.id, now(), 180u); saved() },
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.renew_6_months)) }
            }
        }
        item {
            Text(stringResource(R.string.meeting_points), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() })
        }
        items(points, key = { it.id }) { p ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("• ${p.name}", Modifier.weight(1f))
                TextButton(onClick = { runCatching { plan.remove("meeting_points", p.id); saved() } },
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.remove)) }
            }
        }
        item {
            // A meeting point is placed at the approximate position of the
            // phone (taken on site): no typed coordinates, no online map.
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedTextField(pointName, { pointName = it }, label = { Text(stringResource(R.string.point_name)) },
                    modifier = Modifier.fillMaxWidth())
                val pos = here
                Button(
                    onClick = {
                        if (pos != null && pointName.isNotBlank()) runCatching {
                            plan.addMeetingPoint(pointName.trim(), pos.lat, pos.lon); pointName = ""; saved()
                        }
                    },
                    enabled = pos != null && pointName.isNotBlank(),
                    modifier = Modifier.heightIn(min = MinTouch),
                ) { Text(stringResource(R.string.add_point_here)) }
                if (pos == null) Text(stringResource(R.string.point_needs_position), style = MaterialTheme.typography.bodySmall)
            }
        }
        item {
            Text(stringResource(R.string.plan_contacts), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() })
        }
        items(planContacts, key = { it.id }) { c ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("• ${c.name} — ${c.phone}", Modifier.weight(1f))
                TextButton(onClick = { runCatching { plan.remove("contacts", c.id); saved() } },
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.remove)) }
            }
        }
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                OutlinedTextField(contactName, { contactName = it }, label = { Text(stringResource(R.string.contact_name)) },
                    modifier = Modifier.fillMaxWidth())
                OutlinedTextField(contactPhone, { contactPhone = it }, label = { Text(stringResource(R.string.contact_phone)) },
                    modifier = Modifier.fillMaxWidth())
                Button(onClick = {
                    if (contactName.isNotBlank() && contactPhone.isNotBlank()) runCatching {
                        plan.addContact(contactName.trim(), contactPhone.trim()); contactName = ""; contactPhone = ""; saved()
                    }
                }, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.add_plan_contact)) }
            }
        }
        // Scenarios: the family's own choices per hazard. The official
        // procedure comes from the country pack, never from here.
        item {
            Text(stringResource(R.string.scenarios), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() })
        }
        items(scenarios, key = { it.hazard }) { sc ->
            Row(verticalAlignment = Alignment.CenterVertically) {
                val where = points.firstOrNull { it.id == sc.meetingPoint }?.name
                val who = planContacts.firstOrNull { it.id == sc.contact }?.name
                Text("• " + hazardName(sc.hazard) + (where?.let { " — $it" } ?: "") + (who?.let { " — ☎ $it" } ?: "") +
                    (if (sc.note.isNotBlank()) " — ${sc.note}" else ""), Modifier.weight(1f))
                TextButton(onClick = { runCatching { plan.clearScenario(sc.hazard); saved() } },
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.remove)) }
            }
        }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    // Tap to go to the next choice: large targets, no dropdown.
                    TextButton(onClick = { hazard = (hazard + 1) % HAZARDS.size }, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.scenario_hazard, hazardName(HAZARDS[hazard])))
                    }
                    TextButton(onClick = { scenarioPoint = if (scenarioPoint + 1 >= points.size) -1 else scenarioPoint + 1 },
                        modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.scenario_point,
                            points.getOrNull(scenarioPoint)?.name ?: stringResource(R.string.none)))
                    }
                    TextButton(onClick = { scenarioContact = if (scenarioContact + 1 >= planContacts.size) -1 else scenarioContact + 1 },
                        modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.scenario_contact,
                            planContacts.getOrNull(scenarioContact)?.name ?: stringResource(R.string.none)))
                    }
                    OutlinedTextField(scenarioNote, { scenarioNote = it },
                        label = { Text(stringResource(R.string.scenario_note)) }, modifier = Modifier.fillMaxWidth())
                    Button(onClick = {
                        runCatching {
                            plan.setScenario(HAZARDS[hazard], points.getOrNull(scenarioPoint)?.id,
                                planContacts.getOrNull(scenarioContact)?.id, scenarioNote)
                            scenarioNote = ""; saved()
                        }
                    }, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.scenario_save)) }
                }
            }
        }
        item {
            OutlinedTextField(
                notes,
                { notes = it; runCatching { plan.setNotes(it); app.device.savePlan(plan) } },
                label = { Text(stringResource(R.string.notes)) },
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

@Composable
private fun reminderText(kind: String, item: String): String = when (kind) {
    "add_meeting_point" -> stringResource(R.string.reminder_add_meeting_point)
    "add_contact" -> stringResource(R.string.reminder_add_contact)
    "prepare_kit_item" -> stringResource(R.string.reminder_prepare_kit_item, item)
    "renew_kit_item" -> stringResource(R.string.reminder_renew_kit_item, item)
    "review_plan" -> stringResource(R.string.reminder_review_plan)
    "fix_scenario" -> stringResource(R.string.reminder_fix_scenario, item)
    else -> stringResource(R.string.reminder_family_drill)
}

/** Hazard codes of the core, in display order. */
private val HAZARDS = listOf(
    "flood", "earthquake", "wildfire", "storm", "heatwave",
    "power_cut", "water_cut", "evacuation", "shelter_in_place", "industrial",
)

@Composable
private fun hazardName(code: String): String = when (code) {
    "flood" -> stringResource(R.string.hazard_flood)
    "earthquake" -> stringResource(R.string.hazard_earthquake)
    "wildfire" -> stringResource(R.string.hazard_wildfire)
    "storm" -> stringResource(R.string.hazard_storm)
    "heatwave" -> stringResource(R.string.hazard_heatwave)
    "power_cut" -> stringResource(R.string.hazard_power_cut)
    "water_cut" -> stringResource(R.string.hazard_water_cut)
    "evacuation" -> stringResource(R.string.hazard_evacuation)
    "shelter_in_place" -> stringResource(R.string.hazard_shelter_in_place)
    "industrial" -> stringResource(R.string.hazard_industrial)
    else -> code
}

// ---- Help: country pack, assistant (AI level 1), learning paths ----------

@Composable
private fun AssistantScreen(app: SentinelApp) {
    val pack by app.packContents.collectAsState()
    // Documents and numbers come from the verified country pack; without
    // one, the assistant only gives the built-in emergency number.
    val assistant = remember(pack) {
        Assistant(
            pack.documents,
            pack.emergency.ifEmpty { listOf(EmergencyContact("Urgences", EMERGENCY_NUMBER)) },
            app.clock.now().toULong(),
        )
    }
    var q by remember { mutableStateOf("") }
    var answer by remember { mutableStateOf<org.sentinel.core.ffi.AssistantAnswer?>(null) }
    val context = LocalContext.current
    val generator = remember(pack) {
        val mm = app.modelManager(java.io.File(context.filesDir, "models"), org.sentinel.app.BuildConfig.PACK_SERVER)
        when (val st = mm.state(org.sentinel.app.ai.deviceCapabilities(context))) {
            is org.sentinel.core.ModelManager.State.Ready ->
                runCatching { org.sentinel.app.ai.MediaPipeGenerator(context, st.path) }.getOrNull()
            else -> null
        }
    }
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { PackSection(app, pack) }
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(q, { q = it }, label = { Text(stringResource(R.string.ask_hint)) }, modifier = Modifier.weight(1f))
                Button(onClick = {
                    // AI level 2 when the pack's model is downloaded and verified;
                    // otherwise (null) the core returns the level-1 quotes.
                    answer = assistant.askWithModel(q, 3u, app.clock.now().toULong(), generator)
                }, modifier = Modifier.heightIn(min = MinTouch)) {
                    Text(stringResource(R.string.ask))
                }
            }
        }
        answer?.let { a ->
            if (a.isEmergency) item {
                a.emergency.forEach { n ->
                    Text("${n.service} : ${n.number}", color = MaterialTheme.colorScheme.error, fontSize = 22.sp, fontWeight = FontWeight.Bold)
                }
            }
            if (a.summary.isNotEmpty()) item {
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text(stringResource(R.string.ai_summary), fontWeight = FontWeight.Bold)
                        Text(a.summary)
                    }
                }
            }
            if (a.citations.isEmpty()) item { Text(stringResource(R.string.no_answer)) }
            items(a.citations) { c ->
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp)) {
                        Text("« ${c.quote} »")
                        Text(stringResource(R.string.source, "${c.title} — ${c.owner}",
                            DateFormat.getDateInstance().format(Date(c.validatedAt.toLong() * 1000))), style = MaterialTheme.typography.bodySmall)
                        if (c.reviewOverdue) Text(stringResource(R.string.review_overdue), color = MaterialTheme.colorScheme.error)
                    }
                }
            }
            item { Text(a.notice, style = MaterialTheme.typography.bodySmall) }
        }
    }
}

/** Reading a validated content of the pack, with its source. */
@Composable
private fun ContentReader(c: org.sentinel.core.ffi.ContentView, onDone: () -> Unit, onBack: () -> Unit) {
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item {
            TextButton(onClick = onBack, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.back)) }
        }
        item { Text(c.title, style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() }) }
        item {
            Text(stringResource(R.string.source, c.owner,
                DateFormat.getDateInstance().format(Date(c.validatedAt.toLong() * 1000))), style = MaterialTheme.typography.bodySmall)
        }
        if (c.reviewOverdue) item { Text(stringResource(R.string.review_overdue), color = MaterialTheme.colorScheme.error) }
        items(c.sections) { sec ->
            Column {
                Text(sec.heading, fontWeight = FontWeight.Bold)
                Text(sec.text)
            }
        }
        item {
            Button(onClick = onDone, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.content_done)) }
        }
    }
}

@Composable
private fun levelText(state: String): String = when (state) {
    "locked" -> stringResource(R.string.level_locked)
    "in_progress" -> stringResource(R.string.level_in_progress)
    "complete" -> stringResource(R.string.level_complete)
    "refresh_due" -> stringResource(R.string.level_refresh_due)
    else -> stringResource(R.string.level_withheld)
}

/** Default country for a download: the phone's region, if it has one. */
private fun defaultCountry(): String =
    java.util.Locale.getDefault().country.uppercase().takeIf { Regex("^[A-Z]{2}$").matches(it) } ?: ""

/**
 * The country pack: download from the SENTINEL server, or receive and give
 * it as one file, offline. Every source is verified by the core.
 */
@Composable
private fun PackSection(app: SentinelApp, pack: org.sentinel.core.PackContents) {
    val context = LocalContext.current
    val scope = androidx.compose.runtime.rememberCoroutineScope()
    var country by rememberSaveable { mutableStateOf(defaultCountry()) }
    var busy by remember { mutableStateOf(false) }
    var message by remember { mutableStateOf<String?>(null) }
    val msgInstalled = stringResource(R.string.pack_installed)
    val msgUpToDate = stringResource(R.string.pack_up_to_date)
    val msgUnreachable = stringResource(R.string.pack_unreachable)
    val msgRefused = stringResource(R.string.pack_refused)
    fun say(r: org.sentinel.core.PackResult) {
        message = when (r) {
            is org.sentinel.core.PackResult.Installed -> msgInstalled
            org.sentinel.core.PackResult.UpToDate -> msgUpToDate
            org.sentinel.core.PackResult.Unreachable -> msgUnreachable
            is org.sentinel.core.PackResult.Refused -> msgRefused
        }
    }
    val import = androidx.activity.compose.rememberLauncherForActivityResult(
        androidx.activity.result.contract.ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri == null) return@rememberLauncherForActivityResult
        busy = true
        scope.launch {
            val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                org.sentinel.app.platform.PackFiles.receive(context, uri)?.let { f ->
                    try { app.installPackFile(f.path) } finally { f.delete() }
                } ?: org.sentinel.core.PackResult.Refused("unreadable")
            }
            busy = false; say(r)
        }
    }
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(R.string.pack_title), style = MaterialTheme.typography.titleMedium,
                modifier = Modifier.semantics { heading() })
            if (pack.installed.isEmpty()) Text(stringResource(R.string.pack_none))
            pack.installed.forEach { p ->
                Text(stringResource(R.string.pack_status, p.country, p.version.toString(),
                    DateFormat.getDateInstance().format(Date(p.updatedAt.toLong() * 1000))))
            }
            val server = org.sentinel.app.BuildConfig.PACK_SERVER
            if (server.isEmpty()) {
                Text(stringResource(R.string.pack_no_server), style = MaterialTheme.typography.bodySmall)
            } else {
                Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(country, { country = it.uppercase().take(2) },
                        label = { Text(stringResource(R.string.pack_country)) }, modifier = Modifier.weight(1f))
                    Button(onClick = {
                        busy = true
                        scope.launch {
                            val r = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                                app.downloadPack(org.sentinel.core.PackServer(server), country)
                            }
                            busy = false; say(r)
                        }
                    }, enabled = !busy && country.length == 2, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.pack_download))
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                TextButton(onClick = { import.launch(arrayOf("*/*")) }, enabled = !busy,
                    modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.pack_import)) }
                pack.installed.firstOrNull()?.let { p ->
                    TextButton(onClick = {
                        runCatching { org.sentinel.app.platform.PackFiles.share(context, app, p.country) }
                            .onFailure { message = msgRefused }
                    }, enabled = !busy, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.pack_share)) }
                }
            }
            if (busy) Text(stringResource(R.string.pack_busy))
            message?.let { Text(it, fontWeight = FontWeight.Bold) }
            Text(stringResource(R.string.pack_note), style = MaterialTheme.typography.bodySmall)
        }
    }
}

// ---- More: help, learning (ACADEMY / FITNESS), profile and settings ------

@Composable
private fun MoreScreen(app: SentinelApp) {
    var page by rememberSaveable { mutableStateOf("") }
    if (page != "") {
        Column(Modifier.fillMaxWidth()) {
            TextButton(onClick = { page = "" }, modifier = Modifier.heightIn(min = MinTouch)) { Text(stringResource(R.string.back)) }
            when (page) {
                "help" -> AssistantScreen(app)
                "learn" -> LearnScreen(app)
                else -> ProfileScreen(app)
            }
        }
        return
    }
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
        item { Text(stringResource(R.string.tab_more), style = MaterialTheme.typography.titleLarge, modifier = Modifier.semantics { heading() }) }
        for ((id, title, desc) in listOf(
            Triple("help", R.string.more_help, R.string.more_help_desc),
            Triple("learn", R.string.more_learn, R.string.more_learn_desc),
            Triple("profile", R.string.more_profile, R.string.more_profile_desc),
        )) item(key = id) {
            Card(onClick = { page = id }, modifier = Modifier.fillMaxWidth().heightIn(min = MinTouch)) {
                Column(Modifier.padding(16.dp)) {
                    Text(stringResource(title), fontWeight = FontWeight.Bold, fontSize = 18.sp)
                    Text(stringResource(desc))
                }
            }
        }
    }
}

/**
 * ACADEMY (training) and FITNESS (physical preparation) learning paths of
 * the installed country packs: levels unlocked one after the other, the
 * next content to open, a refresher when a step is due again. Only
 * validated contents open (the core withholds the others).
 */
@Composable
private fun LearnScreen(app: SentinelApp) {
    val pack by app.packContents.collectAsState()
    var progressTick by remember { mutableIntStateOf(0) }
    val paths = remember(pack, progressTick) {
        pack.installed.flatMap { p ->
            runCatching { app.packs.learningPaths(p.country, app.clock.now().toULong()) }.getOrDefault(emptyList())
                .map { p.country to it }
        }
    }
    var reading by remember { mutableStateOf<Pair<String, org.sentinel.core.ffi.ContentView>?>(null) }
    reading?.let { (_, c) ->
        ContentReader(c, onDone = {
            runCatching { app.packs.completeContent(c.id, app.clock.now().toULong()) }
            reading = null; progressTick++
        }, onBack = { reading = null })
        return
    }
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        if (paths.isEmpty()) item { Text(stringResource(R.string.learn_empty)) }
        for ((kind, heading) in listOf("academy" to R.string.learn_academy, "fitness" to R.string.learn_fitness)) {
            val mine = paths.filter { it.second.kind == kind }
            if (mine.isEmpty()) continue
            item(key = "h-$kind") {
                Text(stringResource(heading), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() })
            }
            items(mine, key = { it.second.id }) { (country, p) ->
                val done = p.levels.sumOf { it.done.toInt() }
                val total = p.levels.sumOf { it.total.toInt() }.coerceAtLeast(1)
                Card(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(p.title, fontWeight = FontWeight.Bold)
                        Text(stringResource(R.string.learn_progress, p.levelReached.toInt(), p.levels.size, done, total))
                        LinearProgressIndicator(progress = { done.toFloat() / total }, modifier = Modifier.fillMaxWidth())
                        p.levels.forEach { l -> Text("• ${l.title} — ${levelText(l.state)} (${l.done}/${l.total})") }
                        val next = p.next
                        if (next == null) {
                            Text(stringResource(R.string.learn_all_done))
                        } else {
                            val c = remember(next, pack) { runCatching { app.packs.content(country, next, app.clock.now().toULong()) }.getOrNull() }
                            if (c != null) {
                                Button(onClick = { reading = country to c }, modifier = Modifier.fillMaxWidth().heightIn(min = MinTouch)) {
                                    Text(stringResource(R.string.path_open, c.title))
                                }
                            } else {
                                Text(stringResource(R.string.learn_withheld), style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
            }
        }
    }
}

/**
 * Profile and settings: this phone's identity (fingerprint, contact card),
 * the mesh relay mode, the installed country packs and the versions. Nothing
 * here leaves the phone.
 */
@Composable
private fun ProfileScreen(app: SentinelApp) {
    val pack by app.packContents.collectAsState()
    var showQr by rememberSaveable { mutableStateOf(false) }
    val fingerprint = remember { runCatching { app.fingerprint }.getOrDefault("") }
    LazyColumn(Modifier.fillMaxWidth(), verticalArrangement = Arrangement.spacedBy(8.dp)) {
        item { Text(stringResource(R.string.profile_identity), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() }) }
        item {
            Card(Modifier.fillMaxWidth()) {
                Column(Modifier.padding(12.dp)) {
                    Text(stringResource(R.string.profile_fingerprint), fontWeight = FontWeight.Bold)
                    Text(fingerprint.chunked(4).joinToString(" "), fontSize = 18.sp)
                    Text(stringResource(R.string.profile_fingerprint_help), style = MaterialTheme.typography.bodySmall)
                    TextButton(onClick = { showQr = !showQr }, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(if (showQr) R.string.profile_hide_card else R.string.profile_show_card))
                    }
                    if (showQr) QrImage(Base64.getEncoder().encodeToString(app.myCard()))
                }
            }
        }
        item { Text(stringResource(R.string.profile_settings), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() }) }
        item { MeshCard(app) }
        item { Text(stringResource(R.string.profile_relay_help), style = MaterialTheme.typography.bodySmall) }
        item { ModelCard(app) }
        item { Text(stringResource(R.string.profile_packs), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() }) }
        if (pack.installed.isEmpty()) item { Text(stringResource(R.string.profile_no_pack)) }
        items(pack.installed, key = { "p-" + it.country }) { p ->
            Text(stringResource(R.string.profile_pack_line, p.country, p.version.toLong(),
                DateFormat.getDateInstance().format(Date(p.updatedAt.toLong() * 1000))))
        }
        item { Text(stringResource(R.string.profile_about), style = MaterialTheme.typography.titleMedium, modifier = Modifier.semantics { heading() }) }
        item {
            Text(stringResource(R.string.profile_core_version, runCatching { org.sentinel.core.ffi.coreVersion() }.getOrDefault("?")))
        }
        item { Text(stringResource(R.string.profile_privacy)) }
    }
}

/** The on-device model (AI level 2): state, download when allowed, removal. */
@Composable
private fun ModelCard(app: SentinelApp) {
    val context = LocalContext.current
    val pack by app.packContents.collectAsState()
    val mm = remember(pack) { app.modelManager(java.io.File(context.filesDir, "models"), org.sentinel.app.BuildConfig.PACK_SERVER) }
    var tick by remember { mutableIntStateOf(0) }
    var busy by remember { mutableStateOf(false) }
    val state = remember(mm, tick) { mm.state(org.sentinel.app.ai.deviceCapabilities(context)) }
    val scope = rememberCoroutineScope()
    Card(Modifier.fillMaxWidth()) {
        Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(stringResource(R.string.model_title), fontWeight = FontWeight.Bold)
            when (state) {
                is org.sentinel.core.ModelManager.State.None -> Text(stringResource(R.string.model_none))
                is org.sentinel.core.ModelManager.State.NotCapable -> Text(stringResource(R.string.model_not_capable))
                is org.sentinel.core.ModelManager.State.Later -> Text(stringResource(R.string.model_later))
                is org.sentinel.core.ModelManager.State.Available -> {
                    Text(stringResource(R.string.model_available, state.model.name, state.model.sizeMb.toInt(), state.model.licence))
                    Button(enabled = !busy, onClick = {
                        busy = true
                        scope.launch(kotlinx.coroutines.Dispatchers.IO) {
                            mm.fetch(org.sentinel.app.ai.deviceCapabilities(context))
                            busy = false; tick++
                        }
                    }, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(if (busy) R.string.model_downloading else R.string.model_download))
                    }
                }
                is org.sentinel.core.ModelManager.State.Ready -> {
                    Text(stringResource(R.string.model_ready, state.model.name))
                    TextButton(onClick = { mm.remove(); tick++ }, modifier = Modifier.heightIn(min = MinTouch)) {
                        Text(stringResource(R.string.model_remove))
                    }
                }
            }
            Text(stringResource(R.string.model_rules), style = MaterialTheme.typography.bodySmall)
        }
    }
}
