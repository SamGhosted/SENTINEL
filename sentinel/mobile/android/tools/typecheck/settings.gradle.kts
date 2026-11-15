// Type-check of the Android app sources WITHOUT the Android SDK (for
// environments where it cannot be downloaded). Not a substitute for the real
// build (`android` CI job): it checks Kotlin types against Robolectric's
// android-all (framework classes, API 36) and Compose Multiplatform desktop
// (same androidx.compose packages), with stubs for Android-only AndroidX APIs.
pluginManagement {
    repositories {
        maven("https://repo1.maven.org/maven2")
        gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories { maven("https://repo1.maven.org/maven2") }
}
rootProject.name = "sentinel-android-typecheck"
include(":core")
project(":core").projectDir = file("../../core")
