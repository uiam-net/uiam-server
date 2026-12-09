plugins {
    `java-library`
    kotlin("jvm")
}

description = "UIAM Gateway API - 网关适配器 SPI（纯契约，零 UIAM/Spring 依赖）"

dependencies {
    testImplementation(kotlin("test"))
}
