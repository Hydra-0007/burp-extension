plugins {
    id("java")
}

repositories {
    mavenCentral()
}

val montoyaApi = "net.portswigger.burp.extensions:montoya-api:2026.7"

// The standalone test harnesses in test/ (RunChecks, AiTests) are plain main-method programs, not JUnit,
// and are never bundled into the extension jar. A separate source set keeps them off the jar's classpath
// while letting `./gradlew check` compile and run them.
sourceSets {
    create("harness") {
        java.setSrcDirs(listOf("test"))
    }
}

dependencies {
    // Provided by Burp at runtime — must NOT be bundled into the extension jar.
    compileOnly(montoyaApi)

    // The harnesses compile and run against the extension's own classes and the Montoya API.
    add("harnessImplementation", montoyaApi)
    add("harnessImplementation", sourceSets["main"].output)
}

tasks.withType<JavaCompile> {
    // Java 17 bytecode, the same level the Montoya API jar is compiled for. Burp runs extensions
    // on its own Java 21+ runtime, which loads Java 17 classes.
    options.release.set(17)
    options.encoding = "UTF-8"
}

tasks.jar {
    archiveBaseName.set("owasp-top10-helper")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    // Deterministic jar: stable entry order and no timestamps, so the same source always produces the
    // same bytes. Makes the CI-built release artifact reproducible.
    isReproducibleFileOrder = true
    isPreserveFileTimestamps = false
}

// Run the standalone harnesses from Gradle, so `./gradlew check` (and `build`) exercise the checks and the
// AI helpers locally, not only in CI. Each harness prints its results and exits non-zero when a case fails,
// which fails the build.
val runCheckHarness by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the functional check harness (test/RunChecks.java)."
    classpath = sourceSets["harness"].runtimeClasspath
    mainClass.set("RunChecks")
}

val runAiHarness by tasks.registering(JavaExec::class) {
    group = "verification"
    description = "Runs the AI helper harness (test/AiTests.java)."
    classpath = sourceSets["harness"].runtimeClasspath
    mainClass.set("com.owasphelper.ai.AiTests")
}

tasks.named("check") {
    dependsOn(runCheckHarness, runAiHarness)
}
