// uiam-core 父模块配置
// 这是一个聚合模块，本身不包含代码，只是组织 api 和 biz 子模块

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Core Module - 核心身份认证与用户管理模块"
