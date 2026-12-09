package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema
import tools.jackson.databind.JsonNode

/**
 * 应用模板目录项响应（GET /templates 类接口的列表元素）
 *
 * 模板是全局共享目录（无租户概念）；configSchema/defaultPaths 为结构化 JSON
 * （模板需填写的配置项、默认回调路径），前端据此渲染"从模板新建应用"表单。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Schema(description = "应用模板目录项")
data class AppTemplateResp(
    @field:Schema(description = "模板代码（自然键，如 gitlab/gitea/grafana/jenkins）", example = "gitlab")
    @field:JsonProperty("code")
    val code: String,

    @field:Schema(description = "模板名称", example = "GitLab 自建")
    @field:JsonProperty("name")
    val name: String,

    @field:Schema(description = "模板分类（如 代码托管/可观测/CI-CD/网盘/文档/IM 协同/研发管理）", example = "代码托管")
    @field:JsonProperty("category")
    val category: String,

    @field:Schema(description = "协议类型（OIDC/SAML/HEADER/LINK/LDAP_SERVER）", example = "OIDC")
    @field:JsonProperty("protocol")
    val protocol: String,

    @field:Schema(description = "图标地址")
    @field:JsonProperty("icon_url")
    val iconUrl: String? = null,

    @field:Schema(description = "文档地址")
    @field:JsonProperty("docs_url")
    val docsUrl: String? = null,

    // JsonNode 必须是 tools.jackson（Jackson 3）：HTTP 响应由 Spring Boot 4 的 Jackson 3
    // 序列化，Jackson 2 节点会被当作普通 bean 输出 isXxx() 元属性（{"array":true,...}）。
    @field:Schema(description = "配置项 schema（描述该模板需填写的配置）")
    @field:JsonProperty("config_schema")
    val configSchema: JsonNode? = null,

    @field:Schema(description = "默认回调/跳转路径")
    @field:JsonProperty("default_paths")
    val defaultPaths: JsonNode? = null,

    @field:Schema(description = "展示排序（小者在前）", example = "0")
    @field:JsonProperty("sort_order")
    val sortOrder: Int = 0,

    @field:Schema(description = "是否启用")
    @field:JsonProperty("enabled")
    val enabled: Boolean = true,
)
