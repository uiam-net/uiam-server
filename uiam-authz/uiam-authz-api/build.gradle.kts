// UIAM Authorization API Module
// RBAC 权限管理 API 定义 - 实体、DTO、接口定义

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Authorization API Module - RBAC权限管理接口定义"

dependencies {
    // ========================================
    // UIAM Core API - 依赖核心API模块
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // UIAM Department API - 依赖组织管理API
    // ========================================
    api(project(":uiam-dept:uiam-dept-api"))

    // ========================================
    // Annotations - 注解支持
    // ========================================
    compileOnly("jakarta.validation:jakarta.validation-api")

    // ========================================
    // unilibs-rest - PageResult/分页（5.2.x 自 unilibs-common 拆出，签名暴露）
    // ========================================
    api("tech.zhenbei:unilibs-rest")

    // ========================================
    // JSON Processing - JSON 序列化
    // ========================================
    compileOnly("com.fasterxml.jackson.core:jackson-databind")
    compileOnly("com.fasterxml.jackson.module:jackson-module-kotlin")

    // ========================================
    // Kotlin - Kotlin 标准库
    // ========================================
    compileOnly("org.jetbrains.kotlin:kotlin-stdlib")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

}
