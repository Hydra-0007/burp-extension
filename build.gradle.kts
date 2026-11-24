plugins {
    id("java")
}

repositories {
    mavenCentral()
}

dependencies {
    // Provided by Burp at runtime — must NOT be bundled into the extension jar.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2026.7")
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
