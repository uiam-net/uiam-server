// UIAM Authorization Business Logic Module
// RBAC 权限管理业务逻辑实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Authorization Business Logic Module - RBAC权限管理业务实现"

dependencies {
    // ========================================
    // UIAM Authorization API - 依赖自己的 API 模块
    // ========================================
    api(project(":uiam-authz:uiam-authz-api"))

    // ========================================
    // UIAM Authentication API - 依赖认证API（用于用户会话管理）
    // ========================================
    api(project(":uiam-authn:uiam-authn-api"))

    // ========================================
    // UIAM Department API - 依赖组织管理API
    // ========================================
    api(project(":uiam-dept:uiam-dept-api"))

    // ========================================
    // UIAM Audit API - 依赖审计API（管理端点 @Audited 审计注解）
    // ========================================
    implementation(project(":uiam-audit:uiam-audit-api"))

    // ========================================
    // UIAM Core API - 依赖核心 API（不依赖 core-biz，避免循环依赖）
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // ========================================
    // UIAM Core Biz - 依赖核心业务实现（用于 UserContext）
    // ========================================
    implementation(project(":uiam-core:uiam-core-biz"))

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================

    // Unilibs Common - 提供通用工具类和基础组件
    api("tech.zhenbei:unilibs-common")

    // Unilibs Web - 提供 Web MVC + Validation + AOP + 异常处理
    api("tech.zhenbei:unilibs-web-spring-boot-starter")

    // Unilibs Redis - 提供 Redisson + Jedis + 缓存配置
    api("tech.zhenbei:unilibs-redis-spring-boot-starter")

    // Spring Cache - Redis 缓存支持
    implementation("org.springframework.boot:spring-boot-starter-cache")

    // Spring Security - 权限检查需要
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.security:spring-security-oauth2-resource-server")
    implementation("org.springframework.security:spring-security-oauth2-jose")
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // jOOQ 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    api(project(":uiam-jooq"))

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Database Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
