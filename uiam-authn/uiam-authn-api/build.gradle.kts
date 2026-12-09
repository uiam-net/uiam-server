// UIAM Authentication API Module - Interface definitions and DTOs
// 接口定义和数据传输对象

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Authentication API Module - Interface definitions and DTOs"

dependencies {
    // ========================================
    // Spring Security (API only)
    // ========================================
    compileOnly("org.springframework.security:spring-security-core")
    compileOnly("org.springframework.security:spring-security-oauth2-authorization-server")

    // ========================================
    // Core API (for ApplicationEntity and ApplicationResp)
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // Validation
    // ========================================
    api("jakarta.validation:jakarta.validation-api")

    // ========================================
    // unilibs-rest - PageResult/分页（5.2.x 自 unilibs-common 拆出，签名暴露）
    // ========================================
    api("tech.zhenbei:unilibs-rest")

    // ========================================
    // Servlet API (for HttpServletRequest)
    // ========================================
    compileOnly("jakarta.servlet:jakarta.servlet-api")

    // ========================================
    // JSON (Spring Boot 4 uses tools.jackson)
    // ========================================
    api("tools.jackson.core:jackson-databind")
    api("tools.jackson.module:jackson-module-kotlin")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

}
