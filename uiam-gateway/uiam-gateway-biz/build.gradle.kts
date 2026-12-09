// UIAM Gateway Biz Module
// 网关适配器注册表与管理端点（/admv1/gateway-adapters）

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Gateway Biz - 适配器注册表与管理端点"

dependencies {
    // ========================================
    // UIAM Gateway API - 网关适配器 SPI 契约（纯模型，零 UIAM/Spring 依赖）
    // ========================================
    api(project(":uiam-gateway:uiam-gateway-api"))

    // ========================================
    // UIAM Authz API - 权限码注解（@RequiresPermission，P12 写端点标注）
    // ========================================
    implementation(project(":uiam-authz:uiam-authz-api"))

    // ========================================
    // Unilibs Starters - 版本由 unilibs BOM 管理
    // （镜像 uiam-agent-biz 的既有配置：Web starter 提供 Web MVC + Validation + Jackson）
    // ========================================

    // Unilibs Common - 提供通用工具类和基础组件
    api("tech.zhenbei:unilibs-common")

    // Unilibs Web - 提供 Web MVC + Validation + AOP + 异常处理
    api("tech.zhenbei:unilibs-web-spring-boot-starter")

    // OpenAPI 注解（通过 unilibs-openapi 传递）
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    // Jackson 2 databind - ObjectMapper 注入（@Bean 由 boot 容器提供）。
    // 注意：unilibs-common 传递的是 Jackson 3（tools.jackson.* 包），不含 com.fasterxml 包；
    // 本模块 main 原先靠 unilibs-openapi（compileOnly）传递 Jackson 2，测试编译拿不到，
    // 故显式声明（版本由 unilibs BOM 管理；boot 运行时 jackson2 已由 uiam-agent-biz 引入）。
    implementation("com.fasterxml.jackson.core:jackson-databind")

    // ========================================
    // 测试：standalone MockMvc。
    // spring-test / spring-boot-starter-test / kotlin-test-junit5 由根构建脚本
    // 对所有 java 插件模块统一注入，这里只需补 kotlin-test 断言库（镜像 higress 模块）。
    // ========================================
    testImplementation(kotlin("test"))
}
