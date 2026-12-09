// UIAM Protocol Header Module
// Header 协议（oauth2-proxy 等反向代理消费形态）：userinfo 端点 + oauth2-proxy 配置生成

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Protocol Header - Header 协议（userinfo 端点 + oauth2-proxy 配置生成）"

dependencies {
    // ========================================
    // UIAM Modules
    // ========================================
    // Protocol Core - 协议抽象接口
    api(project(":uiam-protocol:uiam-protocol-core"))

    // UIAM Authn API - 认证接口和 DTOs
    api(project(":uiam-authn:uiam-authn-api"))

    // ========================================
    // Spring Boot Autoconfigure（@ConditionalOnProperty + AutoConfiguration.imports）
    // ========================================
    api("org.springframework.boot:spring-boot-autoconfigure")

    // ========================================
    // Spring Web
    // ========================================
    api("org.springframework:spring-web")
    api("org.springframework:spring-context")

    // ========================================
    // Spring Security + JWT
    // ========================================
    api("org.springframework.security:spring-security-core")
    api("org.springframework.security:spring-security-oauth2-jose")

    // ========================================
    // JSON Processing
    // ========================================
    implementation("com.fasterxml.jackson.core:jackson-databind")
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin")

    // ========================================
    // Test
    // ========================================
    // RequestMappingHandlerMapping 钉路由的单测需要 servlet API（BOM 管版本）
    testImplementation("jakarta.servlet:jakarta.servlet-api")
}
