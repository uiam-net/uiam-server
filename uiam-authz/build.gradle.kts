// UIAM Authorization Module - RBAC权限管理
// 提供角色管理、用户角色关联、组织角色、数据权限等功能

plugins {
    `java-library`
    kotlin("jvm")
    kotlin("plugin.spring")
}

description = "UIAM Authorization Module - RBAC权限管理"

// 父模块不包含具体代码，只管理子模块
