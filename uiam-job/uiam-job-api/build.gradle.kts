// UIAM Job API Module
// 任务中心契约：种子声明（Seed/Contributor）、管理/触发/实例服务接口与 DTO。
// 业务域实现 JobHandler 只需依赖本模块（api 重导出 unilibs-job-core 的 SPI）。

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Job API - 任务中心契约（种子/服务接口/DTO）"

dependencies {
    // ========================================
    // unilibs job-core - JobHandler / JobLogFrameworkService SPI
    // 5.0.7 起从 starter 拆出的零 Spring 依赖契约层，经 api 重导出给业务域
    // ========================================
    api("tech.zhenbei:unilibs-job-core")

    // ========================================
    // Unilibs Common / Rest - 通用类型与 PageResult 分页
    // （5.2.x 起 PageResult 自 common 拆到 rest，签名暴露）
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
