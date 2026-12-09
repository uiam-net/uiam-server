package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 应用 SSO 启动响应（GET /v1/user/applications/{id}/launch）
 *
 * 协议分发产物（app-protocol-adapter Task 5）：前端拿到后按 binding 处理——
 * - `REDIRECT`：自行跳转/新开 [launchUrl]（OIDC=授权端点，LINK/HEADER=配置的工作台链接）；
 * - `POST`：渲染 [post] 隐藏字段并自动提交表单（P2 SAML 预留，本任务不产出）。
 *
 * 不可启动（SAML/LDAP_SERVER 未支持、LINK 未配链接等）直接业务异常，不再返回静默
 * `launchUrl=null`；列表页 `sso.launchable` 仍用于按钮置灰。
 *
 * wire 契约：蛇形命名、UUID-only（无 Long id）。快照注册在 ConsumerWireSnapshotTest
 * userportal 清单（Task 12 补注册）。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Schema(description = "应用 SSO 启动响应")
data class ApplicationLaunchResp(
    @field:Schema(description = "绑定方式：REDIRECT=跳转 launchUrl；POST=自动提交表单", example = "REDIRECT")
    @field:JsonProperty("binding")
    val binding: String,

    @field:Schema(description = "REDIRECT 绑定的跳转地址（binding=POST 时为空）")
    @field:JsonProperty("launch_url")
    val launchUrl: String? = null,

    @field:Schema(description = "POST 绑定的自动提交表单（binding=REDIRECT 时为空，P2 SAML 预留）")
    @field:JsonProperty("post")
    val post: PostBindingDto? = null,
) {

    @Schema(description = "POST 绑定自动提交表单")
    data class PostBindingDto(
        @field:Schema(description = "表单提交地址")
        @field:JsonProperty("action_url")
        val actionUrl: String,

        @field:Schema(description = "表单隐藏字段")
        @field:JsonProperty("fields")
        val fields: Map<String, String>,
    )

    companion object {
        const val BINDING_REDIRECT = "REDIRECT"
        const val BINDING_POST = "POST"

        /** REDIRECT 绑定的便捷构造。 */
        fun redirect(launchUrl: String): ApplicationLaunchResp =
            ApplicationLaunchResp(binding = BINDING_REDIRECT, launchUrl = launchUrl)
    }
}
