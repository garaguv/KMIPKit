// The KMIPKit plugin for the IDEs of JetBrains (docs/editors.md). Built with
// the IntelliJ Platform Gradle Plugin against IntelliJ IDEA 2026.3; it
// depends on the platform only, and on the YAML and JSON plugins optionally.
import org.jetbrains.intellij.platform.gradle.TestFrameworkType

plugins {
    java
    id("org.jetbrains.intellij.platform") version "2.20.1"
}

group = "io.github.kmipkit"
version = "1.6.0"

repositories {
    mavenCentral()
    intellijPlatform {
        defaultRepositories()
    }
}

dependencies {
    intellijPlatform {
        // IntelliJ IDEA Community is no longer published since 2025.3: the
        // unified IntelliJ IDEA, whose free part is the same platform.
        intellijIdea("2026.3.1")
        bundledPlugin("org.jetbrains.plugins.yaml")
        bundledPlugin("com.intellij.modules.json")
        testFramework(TestFrameworkType.Platform)
    }
    testImplementation("junit:junit:4.13.2")
}

// The version of every dependency is in gradle.lockfile, written with
// ./gradlew buildPlugin test verifyPluginProjectConfiguration --write-locks
dependencyLocking {
    lockAllConfigurations()
}

tasks.withType<JavaCompile> {
    options.release = 21
}

intellijPlatform {
    // The page of settings is found by its title; no index of options.
    buildSearchableOptions = false
    pluginConfiguration {
        ideaVersion {
            sinceBuild = "253"
        }
    }
    publishing {
        token = providers.environmentVariable("JETBRAINS_MARKETPLACE_TOKEN")
    }
}
