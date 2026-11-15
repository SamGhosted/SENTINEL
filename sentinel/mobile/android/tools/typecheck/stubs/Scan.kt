@file:Suppress("unused", "UNUSED_PARAMETER")
package com.journeyapps.barcodescanner
class ScanIntentResult { val contents: String? = null }
class ScanContract : androidx.activity.result.contract.ActivityResultContract<ScanOptions, ScanIntentResult>()
class ScanOptions { fun setBeepEnabled(b: Boolean) = this; fun setOrientationLocked(b: Boolean) = this }
