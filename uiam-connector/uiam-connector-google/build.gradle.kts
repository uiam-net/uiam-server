// UIAM Connector - Google
// Google OAuth 2.0 登录连接器

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Connector - Google (OAuth 2.0 登录)"

dependencies {
    implementation(project(":uiam-connector:uiam-connector-core"))
    implementation(project(":uiam-core:uiam-core-api"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    // RestClient 响应解析为 JsonNode 需要 jackson-databind 在编译类路径
    implementation("com.fasterxml.jackson.core:jackson-databind")
}
