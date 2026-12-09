// UIAM Bridge Biz Module
// 桥接域实现（legacy ERP sidecar bridge）：Sidecar 身份源生命周期（M2M 应用供给/密钥轮换/
// 三阶段主权切换/实体接管/删除）、管理端 AdminIdentitySourceController 与 Resp 装配器。
// 运行时隧道 Hub、同步引擎、回写 Outbox 由后续任务在同一模块内扩展。

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Bridge Biz - legacy ERP sidecar bridge 实现"

dependencies {
    // ========================================
    // UIAM Bridge API - 依赖自己的 API 模块
    // ========================================
    api(project(":uiam-bridge:uiam-bridge-api"))

    // ========================================
    // UIAM 各域实现/契约
    // - core-biz：RequestContext / 仓储（IdentitySource*Repository）
    // - dept-biz：组织服务（claim 时解析内部 id）
    // - authz-biz / authz-api：@RequiresPermission 权限注解、角色/租户权限服务
    // - authn-api：M2M 应用供给与密钥轮换（IApplicationAdminService / IApplicationSecretService）
    // - metadata-biz：桥接实体与扩展属性的联动预留
    // - audit-api：sovereignty-transition 高敏安全审计（@Audited）
    // - agent-biz：云端 proxy-invoke 的 PDP 出口（ProgrammaticDecisionService，Task 11）
    // - audit-biz：proxy-invoke 的 SECURITY 审计落库（IAuditLogService，Task 11）
    // ========================================
    implementation(project(":uiam-core:uiam-core-biz"))
    implementation(project(":uiam-dept:uiam-dept-biz"))
    implementation(project(":uiam-authz:uiam-authz-biz"))
    implementation(project(":uiam-authz:uiam-authz-api"))
    implementation(project(":uiam-authn:uiam-authn-api"))
    implementation(project(":uiam-metadata:uiam-metadata-biz"))
    implementation(project(":uiam-audit:uiam-audit-api"))
    implementation(project(":uiam-agent:uiam-agent-biz"))
    implementation(project(":uiam-audit:uiam-audit-biz"))

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================
    api("tech.zhenbei:unilibs-common")
    api("tech.zhenbei:unilibs-web-spring-boot-starter")
    api("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api("tech.zhenbei:unilibs-redis-spring-boot-starter")

    // jOOQ 生成的类型安全表/字段
    api(project(":uiam-jooq"))

    // WebSocket：Sidecar 反向隧道（api 暴露，boot 模块 E2E 测试直接用 StandardWebSocketClient）
    api("org.springframework.boot:spring-boot-starter-websocket")

    // ========================================
    // Spring Security - 管理端点鉴权 + 运行面 Sidecar M2M JWT 主体（BridgeSourceGuard）
    // ========================================
    implementation("org.springframework.boot:spring-boot-starter-security")
    implementation("org.springframework.security:spring-security-oauth2-resource-server")
    implementation("org.springframework.security:spring-security-oauth2-jose")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // mockito-kotlin：Kotlin 声明的 mock 方法参数非空，mockito-core 的 Java matcher
    // 返回 null 会触发参数空检查（同 uiam-authn-biz 裁定）
    // ========================================
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.4.0")

    // ========================================
    // Database Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
