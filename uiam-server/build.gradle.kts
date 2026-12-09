// UIAM Server Application - Standalone Startup Module
// 应用启动模块

plugins {
    kotlin("jvm")
    kotlin("plugin.spring")
    id("org.springframework.boot")
}

description = "UIAM Server Application - Standalone Startup Module"

dependencies {
    // ========================================
    // UIAM Modules
    // ========================================
    implementation(project(":uiam-core:uiam-core-api"))
    implementation(project(":uiam-core:uiam-core-biz"))
    implementation(project(":uiam-metadata:uiam-metadata-biz"))    // metadata 域（树引擎 + 扩展属性）
    implementation(project(":uiam-dept:uiam-dept-biz"))         // 组织架构模块
    api(project(":uiam-authn:uiam-authn-biz"))                  // 认证入口模块（改为 api 确保传递性暴露）
    implementation(project(":uiam-authz:uiam-authz-biz"))       // 授权模块（RBAC）
    implementation(project(":uiam-authz:uiam-authz-api"))       // 权限码注解（@RequiresPermission，P12 写端点标注）
    implementation(project(":uiam-agent:uiam-agent-biz"))       // Agent 工具模块（P4 MCP）
    implementation(project(":uiam-job:uiam-job-biz"))           // 任务中心（定义正本/执行历史/手动触发/实例层）
    implementation(project(":uiam-bridge:uiam-bridge-biz"))     // 桥接域（legacy ERP sidecar bridge 管理面 + 生命周期）
    implementation("tech.zhenbei:unilibs-job-spring-boot-starter") // 任务引擎（Quartz 装配 + SchedulerManager + @Async TTL/虚拟线程）
    implementation(project(":uiam-gateway:uiam-gateway-biz"))            // 网关适配器注册表 + 管理端点
    implementation(project(":uiam-gateway:uiam-gateway-higress"))        // Higress 适配器（新增网关在此挂载）
    implementation(project(":uiam-audit:uiam-audit-biz"))       // 审计日志模块
    implementation(project(":uiam-protocol:uiam-protocol-oidc")) // OIDC 协议模块
    implementation(project(":uiam-protocol:uiam-protocol-header")) // Header 协议模块（userinfo + oauth2-proxy 配置生成）
    implementation(project(":uiam-connector:uiam-connector-core"))  // Connector 核心
    implementation(project(":uiam-connector:uiam-connector-wecom")) // 企业微信 Connector
    implementation(project(":uiam-connector:uiam-connector-weoa"))  // 微信公众号 Connector
    implementation(project(":uiam-connector:uiam-connector-weopen")) // 微信开放平台 Connector
    implementation(project(":uiam-connector:uiam-connector-weapp")) // 微信小程序 Connector
    implementation(project(":uiam-connector:uiam-connector-github")) // GitHub Connector
    implementation(project(":uiam-connector:uiam-connector-google")) // Google Connector

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // ========================================

    // Web MVC 基础封装（统一异常处理、全局响应、CORS 等）
    implementation("tech.zhenbei:unilibs-web-spring-boot-starter")

    // OpenAPI 文档 - 通过 unilibs-openapi 传递引入 springdoc 3.0.x
    implementation("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // ========================================
    // Database Driver - 版本由 unilibs BOM 管理
    // ========================================
    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")

    // ========================================
    // Database Migration - Liquibase
    // ========================================
    // Spring Boot 4.x 使用官方 Liquibase starter
    implementation("org.springframework.boot:spring-boot-starter-liquibase")

    // Observability（081/082）：健康探针（DB/Redis 分层）+ /actuator/prometheus 指标端点
    implementation("org.springframework.boot:spring-boot-starter-actuator")
    runtimeOnly("io.micrometer:micrometer-registry-prometheus")

    // ========================================
    // Development Tools - 版本由 Spring Boot BOM 管理
    // ========================================
    // developmentOnly("org.springframework.boot:spring-boot-devtools")
    // 注意：spring-boot-configuration-processor 已由 uiam-spring-boot-application
    // convention plugin 统一声明，无需在此重复。

    // mockito-kotlin：Kotlin 声明的 mock 方法参数非空，mockito-core 的 Java matcher
    // 返回 null 会触发参数空检查（同 uiam-authn-biz 裁定）
    testImplementation("org.mockito.kotlin:mockito-kotlin:5.4.0")
}

// Spring Boot 打包配置
tasks.getByName<org.springframework.boot.gradle.tasks.bundling.BootJar>("bootJar") {
    enabled = true
    archiveClassifier.set("")  // 去掉 -boot 后缀
    mainClass.set("net.uiam.server.UiamServerApplicationKt")  // Kotlin 顶层函数的 main
}

tasks.getByName<Jar>("jar") {
    enabled = true
}

// 配置 bootRun 任务用于开发调试
tasks.named<org.springframework.boot.gradle.tasks.run.BootRun>("bootRun") {
    mainClass.set("net.uiam.server.UiamServerApplicationKt")

    // JVM 参数
    jvmArgs = listOf(
        "-Dspring.output.ansi.enabled=always",
        "-Dfile.encoding=UTF-8"
    )
}

// 契约快照守卫（ConsumerWireSnapshotTest）：Gradle 默认不把命令行 -D 系统属性透传给
// 测试 JVM，显式转发 regenerate 开关（-Duiam.contract.update=true）。
tasks.withType<Test>().configureEach {
    systemProperty("uiam.contract.update", System.getProperty("uiam.contract.update") ?: "false")
}
