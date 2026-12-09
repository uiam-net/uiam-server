plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Metadata API Module - 统一树引擎（taxonomy）与扩展属性（attribute）契约"

dependencies {
    api("jakarta.validation:jakarta.validation-api")
    api("tools.jackson.core:jackson-databind")
    api("tools.jackson.module:jackson-module-kotlin")
    api("org.springframework:spring-web")
    compileOnly("jakarta.servlet:jakarta.servlet-api")
    compileOnly("org.springframework.security:spring-security-core")
    api("tech.zhenbei:unilibs-common")
    // unilibs-rest - PageResult/分页（5.2.x 自 unilibs-common 拆出，签名暴露）
    api("tech.zhenbei:unilibs-rest")
    compileOnly("org.springframework.boot:spring-boot-autoconfigure")
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
}
