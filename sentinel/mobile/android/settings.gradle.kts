// SENTINEL Android. The `:core` module (Kotlin/JVM: UniFFI bindings of the
// Rust core + app logic) builds and is tested anywhere; the `:app` module
// (Jetpack Compose) needs the Android SDK and is included only when it is
// available (ANDROID_HOME / ANDROID_SDK_ROOT or local.properties).
pluginManagement {
    repositories {
        google { content { includeGroupByRegex("(com\\.android|androidx|com\\.google)(\\..*)?") } }
        maven("https://repo1.maven.org/maven2") // Maven Central
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        // Only Android artifacts come from Google's repository.
        google { content { includeGroupByRegex("(com\\.android|androidx|com\\.google)(\\..*)?") } }
        maven("https://repo1.maven.org/maven2") // Maven Central
    }
}

rootProject.name = "sentinel-android"
include(":core")

val sdk = System.getenv("ANDROID_HOME") ?: System.getenv("ANDROID_SDK_ROOT")
    ?: file("local.properties").takeIf { it.exists() }?.readLines()
        ?.firstOrNull { it.startsWith("sdk.dir=") }?.removePrefix("sdk.dir=")
if (sdk != null && file(sdk).isDirectory) {
    include(":app")
}
