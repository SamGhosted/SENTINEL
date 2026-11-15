plugins {
    kotlin("jvm") version "2.3.21"
    id("org.jetbrains.kotlin.plugin.compose") version "2.3.21"
    // 1.6.x: last line whose desktop artifacts are all on Maven Central.
    id("org.jetbrains.compose") version "1.6.11"
}

kotlin { compilerOptions { jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17) } }
java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

val app = file("../../app")
val generatedR = layout.buildDirectory.dir("generated/r")

// R.string constants from the app's strings.xml.
val genR by tasks.registering {
    val strings = app.resolve("src/main/res/values/strings.xml")
    inputs.file(strings)
    outputs.dir(generatedR)
    doLast {
        val names = Regex("name=\"([a-z_]+)\"").findAll(strings.readText()).map { it.groupValues[1] }
        val out = generatedR.get().asFile.resolve("R.kt")
        out.parentFile.mkdirs()
        out.writeText(
            "package org.sentinel.app\nobject R { object string {\n" +
                names.joinToString("\n") { "const val $it = 0" } + "\n} }\n",
        )
    }
}

sourceSets.main { kotlin.srcDirs(app.resolve("src/main/kotlin"), "stubs", generatedR) }
tasks.named("compileKotlin") { dependsOn(genR) }

dependencies {
    compileOnly("org.robolectric:android-all:16-robolectric-13921718")
    implementation(project(":core"))
    compileOnly("net.java.dev.jna:jna:5.19.1")
    implementation(compose.desktop.currentOs)
    implementation(compose.material3)
    implementation("com.google.zxing:core:3.5.3")
}
