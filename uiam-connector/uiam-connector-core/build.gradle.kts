plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Connector Core - SPI, registry, services, and controllers"

dependencies {
    implementation(project(":uiam-core:uiam-core-api"))
    implementation(project(":uiam-core:uiam-core-biz"))
    implementation(project(":uiam-authn:uiam-authn-api"))
    // UIAM Authz API - 权限码注解（@RequiresPermission，P12 写端点标注）
    implementation(project(":uiam-authz:uiam-authz-api"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    implementation("org.springframework.boot:spring-boot-starter-validation")
    implementation("org.springframework.boot:spring-boot-starter-data-redis")
    implementation("tech.zhenbei:unilibs-jooq-spring-boot-starter")
    api(project(":uiam-jooq"))
    implementation("tech.zhenbei:unilibs-common")
    compileOnly("tech.zhenbei:unilibs-openapi-spring-boot-starter")
    // 单测需构造 Jwt / JwtAuthenticationToken，覆盖控制器对登录身份（identity_uuid claim）的校验；
    // 仅测试域，版本由 Boot BOM 管理（与 uiam-core-biz 同款）
    testImplementation("org.springframework.boot:spring-boot-starter-oauth2-resource-server")
}
