// UIAM Core API Module - Interface definitions and DTOs
// 接口定义和数据传输对象

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Core API Module - Interface definitions and DTOs"

dependencies {
    // ========================================
    // UIAM Metadata API - 扩展属性契约（UserResp.customFields 引用 AttributeValueResp）
    // ========================================
    api(project(":uiam-metadata:uiam-metadata-api"))

    // Validation - 版本由 unilibs BOM 管理
    api("jakarta.validation:jakarta.validation-api")

    // JSON - 版本由 unilibs BOM 管理
    api("tools.jackson.core:jackson-databind")
    api("tools.jackson.module:jackson-module-kotlin")

    // Spring Web - 提供 HttpStatus 等
    api("org.springframework:spring-web")
    // Jakarta Servlet - 提供 HttpServletRequest 等
    compileOnly("jakarta.servlet:jakarta.servlet-api")

    // Spring Security - 用于 SecurityUtils (compileOnly，由使用方提供实现)
    compileOnly("org.springframework.security:spring-security-core")
    compileOnly("org.springframework.security:spring-security-oauth2-core")
    compileOnly("org.springframework.security:spring-security-oauth2-jose")

    // Unilibs Common - 提供 ErrorCode 等
    api("tech.zhenbei:unilibs-common")

    // unilibs-rest - PageResult/分页（5.2.x 自 unilibs-common 拆出，签名暴露）
    api("tech.zhenbei:unilibs-rest")

    // Spring Boot Autoconfigure - 版本由 Spring Boot BOM 管理
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

}
