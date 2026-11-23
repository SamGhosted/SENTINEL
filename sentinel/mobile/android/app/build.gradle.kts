// SENTINEL Android app (Jetpack Compose). Needs the Android SDK; the Rust
// core is cross-compiled with cargo-ndk into src/main/jniLibs (see
// docs/sentinel/MOBILE.md and the `android` CI job).
plugins {
    // AGP 9 compiles Kotlin itself (built-in Kotlin): no separate kotlin-android plugin.
    id("com.android.application") version "9.5.1"
    id("org.jetbrains.kotlin.plugin.compose") version "2.3.21"
}

android {
    namespace = "org.sentinel.app"
    compileSdk = 37

    defaultConfig {
        applicationId = "org.sentinel.app"
        // Android 8.0: Keystore AES-GCM, BLE advertising, still common on
        // older, modest phones (§14, reference device).
        minSdk = 26
        targetSdk = 37
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64") }
        // Base URL of the SENTINEL server for pack downloads (https://…), set
        // at build time: -Psentinel.packServer=https://… . Empty: download
        // disabled, packs are received as files only.
        val packServer = providers.gradleProperty("sentinel.packServer").orElse("").get()
        require(packServer.isEmpty() || packServer.startsWith("https://")) { "sentinel.packServer must be https" }
        buildConfigField("String", "PACK_SERVER", "\"$packServer\"")
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    packaging { jniLibs { useLegacyPackaging = false } }

    // UI tests on the JVM (Robolectric): the real Compose screens over the
    // real Rust core built for the host, with runtime-generated test keys.
    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all {
                // Robolectric and Compose over the native core: the default
                // 512 MiB heap runs out with the whole screen suite.
                it.maxHeapSize = "2g"
                val core = project(":core")
                it.dependsOn(":core:testFixtures")
                it.systemProperty("jna.library.path", core.projectDir.resolve("../../../target/debug").canonicalPath)
                it.systemProperty("sentinel.fixtures", core.layout.buildDirectory.dir("fixtures").get().asFile.path)
                // Optional: pre-downloaded Robolectric runtime jars (offline or rate-limited networks).
                providers.gradleProperty("robolectric.dependency.dir").orNull?.let { dir ->
                    it.systemProperty("robolectric.dependency.dir", dir)
                }
            }
        }
    }
}

kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}

dependencies {
    implementation(project(":core"))
    implementation("net.java.dev.jna:jna:5.19.1@aar")

    implementation(platform("androidx.compose:compose-bom:2026.09.00"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.activity:activity-compose:1.13.0")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.11.0")
    implementation("androidx.core:core-ktx:1.19.1")

    // Offline vector map: MapLibre Native (BSD-2-Clause), reading the
    // country pack's PMTiles file from local storage (D55). No account, no
    // telemetry; the style built by the core names local files only.
    implementation("org.maplibre.gl:android-sdk:13.7.1")
    // On-device generative model (AI level 2), optional: MediaPipe LLM
    // Inference runs the model file offered by the signed pack, offline.
    implementation("com.google.mediapipe:tasks-genai:0.10.35")

    // QR codes: generation (ZXing core) and scanning (embedded scanner).
    implementation("com.google.zxing:core:3.5.4")
    implementation("com.journeyapps:zxing-android-embedded:4.3.0")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.18")
    testImplementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(platform("androidx.compose:compose-bom:2026.09.00"))
    testImplementation("androidx.compose.ui:ui-test-junit4")
    debugImplementation("androidx.compose.ui:ui-test-manifest")
}
