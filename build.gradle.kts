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
    // Burp supports extensions compiled for Java 21 or lower.
    sourceCompatibility = "21"
    targetCompatibility = "21"
    options.encoding = "UTF-8"
}

tasks.jar {
    archiveBaseName.set("owasp-top10-helper")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
}
