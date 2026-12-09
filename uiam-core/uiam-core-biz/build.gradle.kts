// UIAM Core Business Logic Module
// 核心业务逻辑实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Core Business Logic Module"

dependencies {
    // ========================================
    // UIAM Core API
    // ========================================
    api(project(":uiam-core:uiam-core-api"))

    // 任务中心契约（JobHandler/JobSeedContributor：租户到期/外包成员到期 handler 在本模块）
    api(project(":uiam-job:uiam-job-api"))

    // ========================================
    // UIAM Metadata Biz - 扩展属性定义层（值链/搜索编译器引用 attribute 仓储与服务）
    // ========================================
    implementation(project(":uiam-metadata:uiam-metadata-biz"))

    // ========================================
    // UIAM Department API - 组织架构（可选功能）
    // ========================================
    api(project(":uiam-dept:uiam-dept-api"))

    // ========================================
    // UIAM Audit API - 审计日志注解
    // ========================================
    implementation(project(":uiam-audit:uiam-audit-api"))

    // ========================================
    // UIAM Authz API - 权限码注解（@RequiresPermission，P12 写端点标注）
    // ========================================
    implementation(project(":uiam-authz:uiam-authz-api"))

    // ========================================
    // UIAM Authn API - 认证模块（会话管理需要）
    // ========================================
    implementation(project(":uiam-authn:uiam-authn-api"))

    // ========================================
    // Spring Security Core - 异常处理需要 (AccessDeniedException, AuthenticationException)
    // ========================================
    compileOnly("org.springframework.security:spring-security-core")
    testImplementation("org.springframework.security:spring-security-core")

    // WebhookEventListener 单测：裸 ObjectMapper 序列化事件里的 OffsetDateTime 需要 jsr310 模块
    // （生产环境由 boot 应用的全局 ObjectMapper 提供；版本由 Spring Boot BOM 管理）
    testImplementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310")

    // ========================================
    // Spring Security OAuth2 Resource Server - JWT 认证需要
    // ========================================
    compileOnly("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
    testImplementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================

    // Unilibs Common - 提供通用工具类和基础组件
    api("tech.zhenbei:unilibs-common")

    // Unilibs Web - 提供 Web MVC + Validation + AOP + 异常处理
    api("tech.zhenbei:unilibs-web-spring-boot-starter")

    // Spring jOOQ - 数据库访问层
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // 生成的 jOOQ Tables/Record 类（来自 Liquibase changelog）
    api(project(":uiam-jooq"))

    // Unilibs Redis - 提供 Redisson + Jedis + 缓存配置
    api("tech.zhenbei:unilibs-redis-spring-boot-starter")

    // Spring Cache - Redis 缓存支持 (unilibs-redis 启用了 @EnableCaching,需要 CacheManager)
    implementation("org.springframework.boot:spring-boot-starter-cache")

    // Unilibs Logger - 提供日志增强（操作日志、访问日志等）
    api("tech.zhenbei:unilibs-logger-spring-boot-starter")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Database Driver - 版本由 unilibs BOM 管理
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")

    // ========================================
    // JWT - 版本由 unilibs BOM 管理
    // ========================================
    api("io.jsonwebtoken:jjwt-api")
    api("io.jsonwebtoken:jjwt-impl")
    api("io.jsonwebtoken:jjwt-jackson")

    // ========================================
    // Hutool - 工具类库，版本由 unilibs BOM 管理
    // ========================================
    implementation("cn.hutool.v7:hutool-all")
}
