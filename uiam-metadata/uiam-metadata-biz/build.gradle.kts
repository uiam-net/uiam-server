plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Metadata Business Logic Module - 树引擎与扩展属性实现"

dependencies {
    api(project(":uiam-metadata:uiam-metadata-api"))
    // RequestContext / ErrorCodeEnum / throwError 所在模块（core-api 为叶模块，无环）
    api(project(":uiam-core:uiam-core-api"))
    // UIAM Authz API - 权限码注解（@RequiresPermission，P12 写端点标注）
    implementation(project(":uiam-authz:uiam-authz-api"))

    api("tech.zhenbei:unilibs-common")
    api("tech.zhenbei:unilibs-web-spring-boot-starter")
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api(project(":uiam-jooq"))

    compileOnly("org.springframework.security:spring-security-core")
    testImplementation("org.springframework.security:spring-security-core")
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")

    runtimeOnly("com.mysql:mysql-connector-j")
    runtimeOnly("org.postgresql:postgresql")
}
