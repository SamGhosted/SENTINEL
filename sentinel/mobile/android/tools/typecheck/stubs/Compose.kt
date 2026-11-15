@file:Suppress("unused", "UNUSED_PARAMETER")
package androidx.activity.compose
fun androidx.activity.ComponentActivity.setContent(content: @androidx.compose.runtime.Composable () -> Unit) {}
@androidx.compose.runtime.Composable
fun <I, O> rememberLauncherForActivityResult(c: androidx.activity.result.contract.ActivityResultContract<I, O>, cb: (O) -> Unit): androidx.activity.result.ActivityResultLauncher<I> = TODO()
