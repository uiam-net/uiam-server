package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 从模板实例化应用请求
 *
 * 只携带"展示名 + 模板配置"；授权类型/scopes/协议由模板 protocol 决定，调用方不可绕过模板
 * 自行指定，保证模板语义的一致性。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Schema(description = "从模板实例化应用请求")
data class TemplateInstantiateReq(
    @field:Schema(description = "应用名称（缺省时使用模板名称）", example = "巡检工作台")
    @field:JsonProperty("name")
    val name: String? = null,

    @field:Schema(description = "模板配置（约定键：appType=应用类型，redirectUri=回调地址）",
        example = "{\"appType\": \"WEB\", \"redirectUri\": \"https://app.example.com/callback\"}")
    @field:JsonProperty("config")
    val config: Map<String, String> = emptyMap(),
)
