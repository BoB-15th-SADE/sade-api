// Kotlin DSL equivalent for SADE javac symbols integration.

plugins {
    java
    id("org.springframework.boot") version "3.3.0"
}

val sadePluginJar: String by project
val sadeSourceRoot: String by project
val sadeApprovedTsv: String by project
val sadeReportOut: String by project

dependencies {
    annotationProcessor(files(sadePluginJar))
    // Lombok: keep on annotationProcessor if used.
    // annotationProcessor("org.projectlombok:lombok:1.18.34")
    // compileOnly("org.projectlombok:lombok:1.18.34")
}

tasks.withType<JavaCompile>().configureEach {
    options.compilerArgs.addAll(listOf(
        "-Xplugin:SadeCiSymbols $sadeSourceRoot $sadeApprovedTsv $sadeReportOut"
    ))
}
