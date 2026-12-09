plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Connector - WeApp (微信小程序太阳码扫码登录)"

dependencies {
    implementation(project(":uiam-connector:uiam-connector-core"))
    implementation(project(":uiam-core:uiam-core-api"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("tech.zhenbei:unilibs-wechat-spring-boot-starter")
}
