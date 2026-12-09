plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Connector - WeOA (微信公众号服务号)"

dependencies {
    implementation(project(":uiam-connector:uiam-connector-core"))
    implementation(project(":uiam-core:uiam-core-api"))
    // 事件通道需要 core-biz 的 Space/Tenant 仓储（uuid → 内部 id 解析与租户 code 取值）
    implementation(project(":uiam-core:uiam-core-biz"))
    implementation("org.springframework.boot:spring-boot-starter-webmvc")
    // MessageId 去重走 Redis（与 connector-core 限流/state 同一 RedisTemplate 装配）
    implementation("org.springframework.boot:spring-boot-starter-data-redis")
    implementation("tech.zhenbei:unilibs-wechat-spring-boot-starter")
}
