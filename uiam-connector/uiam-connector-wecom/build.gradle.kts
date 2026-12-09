plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Connector - WeCom (企业微信)"

dependencies {
    implementation(project(":uiam-connector:uiam-connector-core"))
    implementation(project(":uiam-core:uiam-core-api"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("tech.zhenbei:unilibs-wecom-spring-boot-starter")
}
