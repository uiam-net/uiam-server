// UIAM Audit Business Logic Module
// 审计日志业务逻辑实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Audit Business Logic Module"

dependencies {
    // UIAM Audit API
    api(project(":uiam-audit:uiam-audit-api"))

    // 任务中心契约（JobHandler/JobSeedContributor：风险画像重算 handler 在本模块）
    api(project(":uiam-job:uiam-job-api"))

    // UIAM Core - 依赖核心模块
    api(project(":uiam-core:uiam-core-biz"))

    // 其他业务模块 API - 用于解析 uuid / internalId
    implementation(project(":uiam-authn:uiam-authn-api"))
    implementation(project(":uiam-authz:uiam-authz-api"))
    implementation(project(":uiam-dept:uiam-dept-api"))

    // Unilibs Starters
    api("tech.zhenbei:unilibs-common")
    api("tech.zhenbei:unilibs-web-spring-boot-starter")
    api("tech.zhenbei:unilibs-redis-spring-boot-starter")
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api(project(":uiam-jooq"))

    // Spring AspectJ for aspect-based audit logging
    implementation("org.springframework.boot:spring-boot-starter-aspectj")

    // 审计双主体解析：从 SecurityContextHolder 读 JwtAuthenticationToken claims（principal_type/act）
    implementation("org.springframework.security:spring-security-oauth2-resource-server")
    implementation("org.springframework.security:spring-security-oauth2-jose")

    // Jackson for JSON serialization (Spring Boot 4 uses tools.jackson)
    implementation("tools.jackson.core:jackson-databind")
    implementation("tools.jackson.module:jackson-module-kotlin")

    // Spring Security Core - 测试需要（SecurityUtils 间接依赖）
    testImplementation("org.springframework.security:spring-security-core")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
