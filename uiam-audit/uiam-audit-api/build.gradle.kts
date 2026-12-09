// UIAM Audit API Module
// 审计日志 API 定义

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Audit API Module"

dependencies {
    // Jakarta Validation API
    compileOnly("jakarta.validation:jakarta.validation-api")

    // Jackson for JSON serialization (Spring Boot 4 uses tools.jackson)
    compileOnly("tools.jackson.core:jackson-databind")
    compileOnly("tools.jackson.module:jackson-module-kotlin")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
