import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    kotlin("jvm") version "2.1.21"
}

repositories { mavenCentral() }

tasks.named<KotlinCompile>("compileKotlin") {
    compilerOptions.freeCompilerArgs.addAll(
        "-Xplugin=${providers.gradleProperty("sadePluginJar").get()}",
        "-P", "plugin:sade.kotlin.symbols:root=${project.projectDir.absolutePath}",
        "-P", "plugin:sade.kotlin.symbols:policy=${providers.gradleProperty("sadePolicy").get()}",
        "-P", "plugin:sade.kotlin.symbols:report=${providers.gradleProperty("sadeKotlinReport").get()}",
    )
}

tasks.register("sadeResolvedGavs") {
    doLast {
        val selected = configurations.getByName("compileClasspath").incoming.resolutionResult.allComponents
            .mapNotNull { it.id as? ModuleComponentIdentifier }
            .map { "${it.group}:${it.module}:${it.version}" }.distinct().sorted()
        val output = file(providers.gradleProperty("sadeResolvedGavs").get())
        output.parentFile.mkdirs()
        output.writeText(selected.joinToString(",", "[", "]") { "\"$it\"" } + "\n")
    }
}
