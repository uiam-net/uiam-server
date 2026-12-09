// UIAM Authentication Business Logic Module
// 认证业务逻辑实现

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Authentication Business Logic Module"

dependencies {
    // ========================================
    // UIAM Modules
    // ========================================
    // 依赖 authn-api 获取接口定义
    api(project(":uiam-authn:uiam-authn-api"))

    // 依赖 core-api 获取核心服务接口
    api(project(":uiam-core:uiam-core-api"))

    // 任务中心契约（JobHandler/JobSeedContributor：密钥轮换/密钥归档/OAuth2 授权清理/设备空闲清理 handler 在本模块）
    api(project(":uiam-job:uiam-job-api"))

    // 依赖 core-biz 以访问数据访问层（Mapper）
    // 注意：这是务实的权衡，认证模块需要直接访问用户数据
    implementation(project(":uiam-core:uiam-core-biz"))

    // 依赖 authz-api 获取角色服务接口
    implementation(project(":uiam-authz:uiam-authz-api"))

    // 依赖 authz-biz 获取 Mapper（用于直接查询角色，绕过缓存序列化问题）
    implementation(project(":uiam-authz:uiam-authz-biz"))

    // 依赖 dept-biz 获取组织/用户组 Mapper（AppVisibilityService 反查 group/org 成员关系）
    // 无环：dept-biz → authz-biz → authn-api（仅 api，不到 biz）
    implementation(project(":uiam-dept:uiam-dept-biz"))

    // 依赖 audit-api 获取审计注解
    implementation(project(":uiam-audit:uiam-audit-api"))

    // 依赖 agent-biz 获取 McpAccessGuard（P5：SecurityConfig 对 /mcp/** 的准入守卫接线）
    // 无环：agent-biz → agent-api/authz-api/core-biz，不回依赖 authn-biz
    implementation(project(":uiam-agent:uiam-agent-biz"))

    // ========================================
    // 通过 uiam-protocol:oidc 获取所有 OAuth2/OIDC 功能
    // ========================================
    // 通过 uiam-protocol-oidc 获取所有 OAuth2/OIDC 功能
    api(project(":uiam-protocol:uiam-protocol-oidc"))

    // Header 协议（oauth2-proxy 反代消费形态）：应用管理控制器生成 oauth2-proxy 配置片段
    // （final review Fix B；无环：protocol-header 仅依赖 authn-api，不到 biz）
    implementation(project(":uiam-protocol:uiam-protocol-header"))

    // ========================================
    // Spring Security (基础依赖，主要实现由 protocol-oidc 提供)
    // ========================================
    implementation("org.springframework.boot:spring-boot-starter-security")

    // Observability（081）：登录/黑名单/轮换指标埋点；registry 由 boot actuator 装配，
    // 本模块仅依赖 API（无 actuator 的裁剪部署下 MeterRegistry 缺失，代码空安全降级）
    implementation("io.micrometer:micrometer-core")

    // ========================================
    // WebAuthn/Passkey assertion/attestation 密码学验证（task-10）
    // ========================================
    implementation(libs.webauthn4j.core)

    // ========================================
    // JSON Processing - Jackson Kotlin Module
    // ========================================
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin")
    implementation("com.fasterxml.jackson.datatype:jackson-datatype-jsr310")

    // ========================================
    // jOOQ (replacing MyBatis for GraalVM native image)
    // ========================================
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")

    // jOOQ 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    api(project(":uiam-jooq"))

    // ========================================
    // MySQL Driver
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Test Dependencies
    // ========================================
    testImplementation("org.jetbrains.kotlin:kotlin-test")
    testImplementation("org.springframework.boot:spring-boot-starter-test")
    testImplementation("org.mockito:mockito-core")
    // mockito-kotlin：Kotlin 声明的 mock 方法参数非空，mockito-core 的 Java matcher 返回 null
    // 会触发编译器固有 null 检查（"any(...) must not be null"）；kotlin 变体声明非空不触发
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.4.0")
}
