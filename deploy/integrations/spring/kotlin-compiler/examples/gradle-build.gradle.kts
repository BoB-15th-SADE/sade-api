// Add to the Kotlin application's build.gradle.kts. Build the SADE plugin with
// the same Kotlin compiler version as this application before this task runs.
tasks.named<org.jetbrains.kotlin.gradle.tasks.KotlinCompile>("compileKotlin") {
    compilerOptions.freeCompilerArgs.addAll(
        "-Xplugin=${providers.gradleProperty("sadePluginJar").get()}",
        "-P", "plugin:sade.kotlin.symbols:root=${project.projectDir.absolutePath}",
        "-P", "plugin:sade.kotlin.symbols:policy=${providers.gradleProperty("sadePolicy").get()}",
        "-P", "plugin:sade.kotlin.symbols:report=${providers.gradleProperty("sadeKotlinReport").get()}",
    )
}
