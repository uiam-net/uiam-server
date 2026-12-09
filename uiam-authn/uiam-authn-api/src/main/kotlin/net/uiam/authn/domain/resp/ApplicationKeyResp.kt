package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.Instant

/**
 * 应用密钥响应 DTO
 *
 * @author UIAM Team
 */
data class ApplicationKeyResp(
    /** 密钥 uuid（对外唯一标识） */
    @field:JsonProperty("id")
    var id: String? = null,

    /** 内部数据库主键，仅服务端内部使用 */
    @field:JsonIgnore
    var internalId: Long? = null,

    /** 所属应用内部主键，仅服务端内部使用 */
    @field:JsonIgnore
    var internalAppId: Long? = null,

    /** 密钥ID (Key ID) */
    @field:JsonProperty("kid")
    var kid: String? = null,

    /** 公钥 (PEM格式) */
    @field:JsonProperty("public_key")
    var publicKey: String? = null,

    /** 签名算法 (如 "RS256") */
    @field:JsonProperty("algorithm")
    var algorithm: String? = null,

    /** 使用状态 */
    @field:JsonProperty("use_status")
    var useStatus: String? = null,

    /** 优先级 */
    @field:JsonProperty("priority")
    var priority: Int? = null,

    /** 密钥类型 ("AUTO" 或 "MANUAL") */
    @field:JsonProperty("key_type")
    var keyType: String? = null,

    /** 是否启用轮换 */
    @field:JsonProperty("rotation_enabled")
    var rotationEnabled: Boolean? = null,

    /** 轮换周期 (天) */
    @field:JsonProperty("rotation_period_days")
    var rotationPeriodDays: Int? = null,

    /** 激活时间 */
    @field:JsonProperty("activated_at")
    var activatedAt: Instant? = null,

    /** 退役时间 */
    @field:JsonProperty("retired_at")
    var retiredAt: Instant? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    var createdAt: Instant? = null,

    /** 更新时间 */
    @field:JsonProperty("updated_at")
    var updatedAt: Instant? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}