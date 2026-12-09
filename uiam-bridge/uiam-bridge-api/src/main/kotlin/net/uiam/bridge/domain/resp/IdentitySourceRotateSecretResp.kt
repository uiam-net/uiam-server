package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * Sidecar 密钥轮换响应（POST /admv1/identity-sources/{uuid}/rotate-secret）
 *
 * 新明文 client_secret 仅本次返回，服务端只存 {bcrypt} 哈希 + 明文后 4 位脱敏尾巴；
 * 旧密钥在宽限窗口内并行有效（双密钥重叠轮换）。
 *
 * @author UIAM Team
 */
data class IdentitySourceRotateSecretResp(

    /** Sidecar M2M 应用 clientId */
    @field:JsonProperty("client_id")
    val clientId: String,

    /** 新明文 client_secret（仅本次返回） */
    @field:JsonProperty("client_secret")
    val clientSecret: String,

    /** 明文暴露时刻（一次性语义标记） */
    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime,

    /** 旧密钥宽限窗口到期时刻（到期后旧 secret 401） */
    @field:JsonProperty("old_secret_expires_at")
    val oldSecretExpiresAt: OffsetDateTime,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
