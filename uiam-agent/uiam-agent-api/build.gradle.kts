// UIAM Agent API Module
// MCP Tool 授权接口与 DTO 定义

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Agent API - MCP Tool 授权接口与 DTO"

dependencies {
    // ========================================
    // UIAM Core API - 依赖核心 API 模块
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // Unilibs Common - 提供通用工具类和基础组件
    // ========================================
    api("tech.zhenbei:unilibs-common")

    // unilibs-rest - PageResult/分页（5.2.x 自 unilibs-common 拆出，签名暴露）
    api("tech.zhenbei:unilibs-rest")

    // ========================================
    // Spring Web - 控制器注解（可选，子模块 biz 会引入完整 web）
    // ========================================
    compileOnly("org.springframework:spring-web")

    // ========================================
    // Servlet API - HttpServletRequest 等（可选）
    // ========================================
    compileOnly("jakarta.servlet:jakarta.servlet-api")

    // ========================================
    // JSON Processing - JSON 序列化
    // ========================================
    compileOnly("com.fasterxml.jackson.core:jackson-databind")
    compileOnly("com.fasterxml.jackson.module:jackson-module-kotlin")

    // ========================================
    // Validation - 参数校验注解
    // ========================================
    compileOnly("jakarta.validation:jakarta.validation-api")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
