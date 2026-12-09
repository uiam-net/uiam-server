package net.uiam.agent.toolprovider.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * 工具提供方 PEP M2M 应用密钥轮换响应（POST /v1/tool-providers/{uuid}/rotate-secret）。
 *
 * 新明文 client_secret 仅本次返回，服务端只存哈希；旧密钥在宽限窗口内并行有效。
 * 字段形状对齐 `IdentitySourceRotateSecretResp`。
 *
 * @author UIAM Team
 */
data class ToolProviderRotateSecretResp(

    /** PEP M2M 应用 clientId */
    @field:JsonProperty("client_id")
    val clientId: String,

    /** 新明文 client_secret（仅本次返回） */
    @field:JsonProperty("client_secret")
    val clientSecret: String,

    /** 明文暴露时刻（一次性语义标记） */
    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime,

    /** 旧密钥宽限窗口到期时刻（到期后旧 secret 401）；未配置宽限窗口时为 null */
    @field:JsonProperty("old_secret_expires_at")
    val oldSecretExpiresAt: OffsetDateTime? = null,
)
