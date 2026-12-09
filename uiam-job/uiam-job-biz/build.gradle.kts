// UIAM Job Biz Module
// 任务中心实现：定义正本仓储、管理/触发/实例服务、执行历史（JobLog SPI 落库 + failures_only
// 分流）、日志归档、失败告警。Quartz 引擎装配在 uiam-server boot 模块（unilibs-job starter），
// 本模块只依赖 job-core 的 SPI——对齐「业务语义归任务中心、引擎归底座」的分层。

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Job Biz - 任务中心实现"

dependencies {
    // ========================================
    // UIAM Job API - 依赖自己的 API 模块
    // ========================================
    api(project(":uiam-job:uiam-job-api"))

    // ========================================
    // UIAM Authz API - 权限注解（@RequiresPermission，管理端点标注）
    // ========================================
    api(project(":uiam-authz:uiam-authz-api"))

    // ========================================
    // UIAM Core Biz - RequestContext / SecurityUtils 等运行时支持
    // ========================================
    implementation(project(":uiam-core:uiam-core-biz"))

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================
    api("tech.zhenbei:unilibs-common")
    api("tech.zhenbei:unilibs-web-spring-boot-starter")
    api("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // jOOQ 生成的类型安全表/字段
    api(project(":uiam-jooq"))

    // ========================================
    // Micrometer - 失败告警计数器（uiam.job.execution.failure）
    // ========================================
    implementation("io.micrometer:micrometer-core")

    // ========================================
    // Spring Security - 管理端点鉴权
    // ========================================
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.security:spring-security-oauth2-resource-server")
    implementation("org.springframework.security:spring-security-oauth2-jose")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Database Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
