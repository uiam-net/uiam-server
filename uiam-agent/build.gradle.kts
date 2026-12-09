// UIAM Agent Module - MCP Tool 授权与执行
// 提供 MCP 工具注册、授权校验与执行能力

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Agent Module - MCP Tool 授权与执行"

// 父模块不包含具体代码，只管理子模块
