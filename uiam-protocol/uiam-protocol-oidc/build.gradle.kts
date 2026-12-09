// UIAM Protocol OIDC Module
// OpenID Connect / OAuth2.1 协议完整实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Protocol OIDC - OpenID Connect / OAuth2.1 协议实现"

dependencies {
    // ========================================
    // UIAM Modules
    // ========================================
    // Protocol Core - 协议抽象接口
    api(project(":uiam-protocol:uiam-protocol-core"))

    // UIAM Authn API - 认证接口和 DTOs
    api(project(":uiam-authn:uiam-authn-api"))

    // UIAM Authz API - 授权接口和枚举
    api(project(":uiam-authz:uiam-authz-api"))

    // UIAM Connector Core - 托管登录页 /login/options 解析空间连接器清单（task-7）
    api(project(":uiam-connector:uiam-connector-core"))

    // UIAM Core - 数据访问层和领域模型
    api(project(":uiam-core:uiam-core-biz"))

    // ========================================
    // Spring Authorization Server (OAuth2/OIDC 核心)
    // ========================================
    api("org.springframework.boot:spring-boot-starter-oauth2-authorization-server")

    // ========================================
    // Spring Security
    // ========================================
    api("org.springframework.security:spring-security-core")
    api("org.springframework.security:spring-security-web")
    api("org.springframework.security:spring-security-config")

    // ========================================
    // JWT & JOSE
    // ========================================
    api("org.springframework.security:spring-security-oauth2-jose")
    api("com.nimbusds:nimbus-jose-jwt")

    // ========================================
    // Storage - Redis & JDBC
    // ========================================
    // Redis for token storage
    api("tech.zhenbei:unilibs-redis-spring-boot-starter")

    // JDBC for authorization storage (JdbcTemplate 仍用于 UuidBackfillService，DataSource 也供 jOOQ 使用)
    api("org.springframework.boot:spring-boot-starter-jdbc")

    // jOOQ：本模块的 RegisteredClient/Consent/JWT key 查询已从 JdbcTemplate 迁至 jOOQ DSL
    api("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api(project(":uiam-jooq"))

    // ========================================
    // JSON Processing
    // ========================================
    implementation("com.fasterxml.jackson.core:jackson-databind")
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin")

    // ========================================
    // Apache Commons Lang3 (for reflection utilities)
    // ========================================
    implementation("org.apache.commons:commons-lang3")

    // ========================================
    // Audit（006：/oidc/logout、/oidc/revoke 端点审计）
    // compileOnly——协议模块不传递审计依赖，运行期由 boot 装配解析 IAuditLogService
    // ========================================
    compileOnly(project(":uiam-audit:uiam-audit-biz"))
    testImplementation(project(":uiam-audit:uiam-audit-biz"))
    // mockito-kotlin：Kotlin 声明的 mock 方法参数非空，mockito-core Java matcher 返回 null
    // 会触发编译器固有 null 检查；kotlin 变体声明非空不触发（同 authn-biz）
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.4.0")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    implementation("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
