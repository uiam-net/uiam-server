// UIAM Bridge API Module
// 桥接域契约（legacy ERP sidecar bridge）：主权模式相关请求/响应 DTO、同步任务枚举、
// 生命周期服务接口。业务域（biz/boot）依赖本模块；Sidecar 消费端契约见 SDK 镜像。

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Bridge API - legacy ERP sidecar bridge 契约（DTO/枚举/服务接口）"

dependencies {
    // ========================================
    // UIAM Core API - 身份源 DTO（IdentitySourceCreateReq/Resp 等）与桥接枚举
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // Unilibs Common / Rest - 通用类型与 PageResult 分页
    // ========================================
    api("tech.zhenbei:unilibs-common")
    api("tech.zhenbei:unilibs-rest")

    // ========================================
    // 以下均 compileOnly：api 层零运行时依赖（子模块 biz 会引入完整实现）
    // ========================================
    compileOnly("org.springframework:spring-web")
    compileOnly("jakarta.validation:jakarta.validation-api")
    compileOnly("com.fasterxml.jackson.core:jackson-databind")
    compileOnly("com.fasterxml.jackson.module:jackson-module-kotlin")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
