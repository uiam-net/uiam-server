// UIAM Department Business Logic Module
// 组织管理业务逻辑实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Department Business Logic Module - 组织管理业务实现"

dependencies {
    // ========================================
    // UIAM Department API - 依赖自己的 API 模块
    // ========================================
    api(project(":uiam-dept:uiam-dept-api"))

    // ========================================
    // UIAM Core BIZ - 依赖核心业务模块
    // ========================================
    api(project(":uiam-core:uiam-core-biz"))

    // ========================================
    // UIAM Authz BIZ - 依赖授权模块（用于 SubjectRole 角色分配）
    // ========================================
    implementation(project(":uiam-authz:uiam-authz-biz"))

    // UIAM Authz API - 权限码注解（@RequiresPermission，P12 写端点标注）
    implementation(project(":uiam-authz:uiam-authz-api"))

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
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api(project(":uiam-jooq"))

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Database Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
