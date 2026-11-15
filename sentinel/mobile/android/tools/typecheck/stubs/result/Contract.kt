@file:Suppress("unused", "UNUSED_PARAMETER")
package androidx.activity.result.contract
abstract class ActivityResultContract<I, O>
class ActivityResultContracts { class RequestMultiplePermissions : ActivityResultContract<Array<String>, Map<String, Boolean>>() }
