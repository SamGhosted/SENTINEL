// Kotlin layer over the Rust core: generated UniFFI bindings (never
// committed: produced from the compiled library at build time) and the app
// logic shared by the Compose UI (alerts, mesh, messaging, urgency mode).
plugins {
    kotlin("jvm") version "2.3.21"
}

// Bytecode for Java 17 (Android-compatible), whatever JDK runs Gradle.
kotlin {
    compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) }
}
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

val workspace = projectDir.resolve("../../..").canonicalFile
val cargoTarget = workspace.resolve("target/debug")
val generated = layout.buildDirectory.dir("generated/uniffi")
val fixtures = layout.buildDirectory.dir("fixtures")
val libName = when {
    System.getProperty("os.name").startsWith("Mac") -> "libsentinel_ffi.dylib"
    System.getProperty("os.name").startsWith("Windows") -> "sentinel_ffi.dll"
    else -> "libsentinel_ffi.so"
}

val cargoBuild = tasks.register<Exec>("cargoBuild") {
    description = "Builds the Rust core for the host (JVM tests)."
    workingDir = workspace
    commandLine("cargo", "build", "-p", "sentinel-ffi", "-p", "sentinel-tools")
}

val generateBindings = tasks.register<Exec>("generateBindings") {
    description = "Generates the Kotlin bindings from the compiled library."
    dependsOn(cargoBuild)
    workingDir = workspace
    inputs.file(cargoTarget.resolve(libName))
    outputs.dir(generated)
    commandLine(
        "cargo", "run", "-q", "-p", "sentinel-ffi", "--bin", "uniffi-bindgen", "--",
        "generate", "--library", cargoTarget.resolve(libName).path,
        "--language", "kotlin", "--no-format", "--out-dir", generated.get().asFile.path,
    )
}

// Throwaway development keys and signed sample alerts, generated at test
// time (never committed).
val testFixtures = tasks.register<Exec>("testFixtures") {
    dependsOn(cargoBuild)
    val dir = fixtures.get().asFile
    inputs.file(cargoTarget.resolve("sentinel-keytool"))
    outputs.dir(dir)
    val keytool = cargoTarget.resolve("sentinel-keytool").path
    commandLine(
        "sh", "-c",
        "set -e; rm -rf '$dir'; mkdir -p '$dir'; " +
            "'$keytool' dev-ceremony '$dir' FR 41,-5.5,51.5,10 1800000000 2>/dev/null; " +
            "'$keytool' dev-alert '$dir' actual 48.85,2.35 1800000000 '$dir/actual.sal'; " +
            "'$keytool' dev-alert '$dir' exercise 48.85,2.35 1800000010 '$dir/exercise.sal'; " +
            "'$keytool' dev-pack '$dir' FR 1 1800000000 '$dir/pack'",
    )
}

sourceSets.main {
    kotlin.srcDir(generated)
}

tasks.named("compileKotlin") { dependsOn(generateBindings) }

dependencies {
    // Android uses the `@aar` artifact (see app/build.gradle.kts).
    compileOnly("net.java.dev.jna:jna:5.19.1")
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.11.0")
    testImplementation("net.java.dev.jna:jna:5.19.1")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.13.4")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.13.4")
}

tasks.test {
    dependsOn(testFixtures)
    useJUnitPlatform()
    systemProperty("jna.library.path", cargoTarget.path)
    systemProperty("sentinel.fixtures", fixtures.get().asFile.path)
    testLogging { events("passed", "failed"); exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL }
}
