package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * 应用模板实体（uiam_app_templates，全局共享目录，无租户列）
 *
 * 模板描述"一类接入方式"的预置形态：协议（OIDC/HEADER/LINK/...）、配置项 schema、
 * 默认回调路径等。租户从目录中选用模板实例化为应用（authn_applications.template_code）。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
data class AppTemplateEntity(
    /** 模板代码（自然键主键，如 oidc-generic） */
    var code: String? = null,

    /** 模板名称（展示用） */
    var name: String? = null,

    /** 模板分类（如 standard/social/enterprise） */
    var category: String? = null,

    /** 协议类型（AppProtocol 词表：OIDC/SAML/HEADER/LINK/LDAP_SERVER） */
    var protocol: String = "OIDC",

    /** 图标地址 */
    var iconUrl: String? = null,

    /** 文档地址 */
    var docsUrl: String? = null,

    /** 配置项 schema（JSON 文本，描述该模板需填写的配置） */
    var configSchema: String? = null,

    /** 默认回调/跳转路径（JSON 文本） */
    var defaultPaths: String? = null,

    /** 展示排序（小者在前） */
    var sortOrder: Int = 0,

    /** 是否启用（停用后新应用不可再选用） */
    var enabled: Boolean = true,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null,
)
