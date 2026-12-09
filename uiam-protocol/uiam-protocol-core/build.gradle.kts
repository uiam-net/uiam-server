// UIAM Protocol Core Module
// 协议核心抽象层

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Protocol Core - 协议核心抽象和公共接口"

dependencies {
    // UIAM Core API
    api(project(":uiam-core:uiam-core-api"))

    // Spring Security Core
    compileOnly("org.springframework.security:spring-security-core")

    // Jakarta Servlet
    compileOnly("jakarta.servlet:jakarta.servlet-api")

    // Logging
    implementation("org.slf4j:slf4j-api")
}
