package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 用户端应用面板响应 DTO（V2，基于应用可见性算法）。
 *
 * 与旧 [ApplicationResp] 不同：本 DTO 仅暴露用户端面板所需的最小字段，
 * 并附带可见性来源与 SSO 启动信息。不含密钥/redirect_uri 等管理字段。
 *
 * @author UIAM Team
 */
@Schema(description = "用户端应用面板响应")
data class UserApplicationResp(

    @field:Schema(description = "应用ID（雪花 id 字符串）")
    @field:JsonProperty("id")
    val id: String,

    @field:Schema(description = "客户端ID (OAuth2 client_id)")
    @field:JsonProperty("clientId")
    val clientId: String?,

    @field:Schema(description = "应用名称")
    @field:JsonProperty("name")
    val name: String?,

    @field:Schema(description = "Logo URI")
    @field:JsonProperty("logoUri")
    val logoUri: String?,

    @field:Schema(description = "主页 URI")
    @field:JsonProperty("homeUri")
    val homeUri: String?,

    @field:Schema(description = "应用类型", allowableValues = ["SPA", "Traditional", "Native", "MachineToMachine", "Protected", "SAML"])
    @field:JsonProperty("type")
    val type: String?,

    @field:Schema(description = "应用认证协议（uiam 作为 IdP 的接入协议）", allowableValues = ["OIDC", "SAML", "HEADER", "LINK", "LDAP_SERVER"])
    @field:JsonProperty("protocol")
    val protocol: String,

    @field:Schema(description = "状态：1=启用, 0=禁用")
    @field:JsonProperty("status")
    val status: Int,

    @field:Schema(description = "可见性信息")
    @field:JsonProperty("visibility")
    val visibility: VisibilityInfo,

    @field:Schema(description = "SSO 启动信息")
    @field:JsonProperty("sso")
    val sso: SsoInfo,
) {
    /**
     * @param source 可见性来源：IDENTITY / MEMBERSHIP / GROUP / ORG / ROLE（一期统一 POLICY）
     * @param expiresAt 策略过期时间（可空）
     * @param reason 人类可读原因
     */
    @Schema(description = "应用可见性来源")
    data class VisibilityInfo(
        @field:JsonProperty("source") val source: String,
        @field:JsonProperty("expiresAt") val expiresAt: String?,
        @field:JsonProperty("reason") val reason: String,
    )

    @Schema(description = "SSO 启动信息")
    data class SsoInfo(
        @field:JsonProperty("launchable") val launchable: Boolean,
        @field:JsonProperty("launchUrl") val launchUrl: String?,
    )
}
