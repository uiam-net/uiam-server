// UIAM Department API Module
// 组织管理 API 定义 - 实体、DTO、接口定义

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Department API Module - 组织管理接口定义"

dependencies {
    // ========================================
    // UIAM Core API - 依赖核心API模块
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // Annotations - 注解支持
    // ========================================
    compileOnly("jakarta.validation:jakarta.validation-api")
    compileOnly("jakarta.servlet:jakarta.servlet-api")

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
