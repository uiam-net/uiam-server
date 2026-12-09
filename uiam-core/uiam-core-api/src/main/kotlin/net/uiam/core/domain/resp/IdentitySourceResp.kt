package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.ref.SpaceRef
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 身份源响应
 *
 * @author UIAM Team
 */
data class IdentitySourceResp(
    @field:JsonProperty("id")
    val id: String? = null,

    @field:JsonIgnore
    val internalId: Long? = null,

    @field:JsonProperty("name")
    val name: String? = null,

    @field:JsonProperty("type")
    val type: String? = null,

    @field:JsonProperty("code")
    val code: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null,

    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    @field:JsonProperty("config")
    val config: String? = null,

    @field:JsonProperty("sync_enabled")
    val syncEnabled: Boolean? = null,

    @field:JsonProperty("last_synced_at")
    val lastSyncedAt: OffsetDateTime? = null,

    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime? = null,

    /** 归属空间引用（缺省 = 租户级身份源） */
    @field:JsonProperty("space")
    val space: SpaceRef? = null,

    /** 主权模式（默认主权在 ERP 源） */
    @field:JsonProperty("sovereignty_mode")
    val sovereigntyMode: SovereigntyMode = SovereigntyMode.ERP_MASTER,

    /** 是否启用透传认证（ERP 侧口令校验代理） */
    @field:JsonProperty("pass_through_auth_enabled")
    val passThroughAuthEnabled: Boolean = false,

    /** 是否启用向 ERP 源回写 */
    @field:JsonProperty("writeback_enabled")
    val writebackEnabled: Boolean = false,

    /** Sidecar 隧道状态 */
    @field:JsonProperty("tunnel_status")
    val tunnelStatus: BridgeTunnelStatus = BridgeTunnelStatus.OFFLINE,

    /** Sidecar 最近一次心跳时间 */
    @field:JsonProperty("last_heartbeat_at")
    val lastHeartbeatAt: OffsetDateTime? = null,

    /** 增量同步游标（按实体类型分游标） */
    @field:JsonProperty("sync_cursors")
    val syncCursors: Map<String, String>? = null,

    /** Sidecar M2M 应用 clientId */
    @field:JsonProperty("client_id")
    val clientId: String? = null,

    /** Sidecar 密钥脱敏展示（明文后 4 位） */
    @field:JsonProperty("client_secret_masked")
    val clientSecretMasked: String? = null,

    /** 新颁发 Sidecar 凭据（仅在轮换响应中出现一次） */
    @field:JsonProperty("sidecar_credentials")
    val sidecarCredentials: IdentitySourceSidecarCredentialsResp? = null,

    /** Sidecar M2M 应用内部 id（不出网，双轨字段） */
    @field:JsonIgnore
    val internalSidecarApplicationId: Long? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 身份源 Sidecar 凭据响应（仅在颁发/轮换时返回一次，明文不落库）
 *
 * @author UIAM Team
 */
data class IdentitySourceSidecarCredentialsResp(
    @field:JsonProperty("client_id")
    val clientId: String,

    @field:JsonProperty("client_secret")
    val clientSecret: String,

    @field:JsonProperty("secret_exposed_at")
    val secretExposedAt: OffsetDateTime,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
