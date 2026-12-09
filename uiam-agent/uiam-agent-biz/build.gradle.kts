// UIAM Agent Biz Module
// MCP Tool 注册、授权与执行业务实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Agent Biz - MCP Tool 注册、授权与执行"

dependencies {
    // ========================================
    // UIAM Agent API - 依赖自己的 API 模块
    // ========================================
    api(project(":uiam-agent:uiam-agent-api"))

    // ========================================
    // UIAM Authz API - 复用权限校验相关的异常/类型（IRoleService.assignToMachine）
    // ========================================
    api(project(":uiam-authz:uiam-authz-api"))

    // ========================================
    // UIAM Authn API - Agent 实例化创建 M2M 应用（IApplicationAdminService）
    // ========================================
    implementation(project(":uiam-authn:uiam-authn-api"))

    // ========================================
    // UIAM Core API + Core Biz（RequestContext / SecurityUtils 等运行时支持）
    // ========================================
    implementation(project(":uiam-core:uiam-core-biz"))

    // ========================================
    // UIAM Audit Biz - tools/call 决策审计落库（IAuditLogService / AuditSubjectResolver）
    // ========================================
    implementation(project(":uiam-audit:uiam-audit-biz"))

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================

    // Unilibs Common - 提供通用工具类和基础组件
    api("tech.zhenbei:unilibs-common")

    // Unilibs Web - 提供 Web MVC + Validation + AOP + 异常处理
    api("tech.zhenbei:unilibs-web-spring-boot-starter")

    // Unilibs jOOQ - 提供 DSLContext 自动配置与分页扩展
    api("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // jOOQ 生成的类型安全表/字段
    api(project(":uiam-jooq"))

    // ========================================
    // Spring Security - 权限检查需要
    // ========================================
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.boot:spring-boot-starter-data-redis")
    implementation("org.springframework.security:spring-security-oauth2-resource-server")
    implementation("org.springframework.security:spring-security-oauth2-jose")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Test - Jackson java.time 支持（AgentLifecycleEvent.occurredAt 为 OffsetDateTime；
    // Jackson 2.21+ 默认拒绝无 handler 的 java.time 序列化。生产由 uiam-server 运行时
    // 传递 jsr310 供 JacksonConfig.findAndRegisterModules 注册，测试类路径需显式补齐）
    // ========================================
    testImplementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310")

    // mockito-kotlin：Kotlin 声明的 mock 方法参数非空，mockito-core Java matcher 返回 null
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.4.0")

    // ========================================
    // Database Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
