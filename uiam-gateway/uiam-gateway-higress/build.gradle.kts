plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Gateway Adapter - Higress（配置产物生成，v1: ROUTE_PLUGIN_CONFIG）"

dependencies {
    api(project(":uiam-gateway:uiam-gateway-api"))
    compileOnly("org.springframework:spring-context")
    testImplementation(kotlin("test"))
}
