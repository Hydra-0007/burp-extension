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
    // Target Java 17 bytecode for the widest Burp compatibility: Burp installs run on a
    // bundled Java 17 or Java 21 runtime, and a Java 17 runtime cannot load newer bytecode.
    options.release.set(17)
    options.encoding = "UTF-8"
}

tasks.jar {
    archiveBaseName.set("owasp-top10-helper")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}
