package net.uiam.core.domain.entity

import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import java.time.OffsetDateTime

/**
 * 身份源实体
 *
 * 管理外部身份提供者（LDAP/AD/SAML/OIDC/钉钉/企微/飞书）的连接配置。
 * 属于租户级资源，支持同步用户数据到本地 identity_identities。
 *
 * 桥接域扩展（legacy ERP sidecar bridge）：主权模式、透传认证、回写开关、
 * Sidecar M2M 凭据、增量同步游标与隧道状态。
 *
 * @author UIAM Team
 */
data class IdentitySourceEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 所属租户ID */
    var tenantId: Long? = null,

    /** 身份源名称 */
    var name: String? = null,

    /** 身份源编码（租户内唯一） */
    var code: String? = null,

    /** 类型：LDAP/AD/SAML/OIDC/DINGTALK/WECOM/FEISHU/ERP_SIDECAR */
    var type: String? = null,

    /** 状态：0=禁用，1=启用 */
    var status: Int = 1,

    /** 连接配置（JSON） */
    var config: String? = null,

    /** 是否启用同步 */
    var syncEnabled: Boolean = false,

    /** 最近一次同步时间 */
    var lastSyncedAt: OffsetDateTime? = null,

    /** 所属空间ID（null=租户级身份源） */
    var spaceId: Long? = null,

    /** 主权模式（默认主权在 ERP 源） */
    var sovereigntyMode: SovereigntyMode = SovereigntyMode.ERP_MASTER,

    /** 是否启用透传认证（ERP 侧口令校验代理） */
    var passThroughAuthEnabled: Boolean = false,

    /** 是否启用向 ERP 源回写 */
    var writebackEnabled: Boolean = false,

    /** Sidecar M2M 应用ID（authn_applications.id） */
    var sidecarApplicationId: Long? = null,

    /** Sidecar 密钥明文后 4 位（轮换核对用） */
    var sidecarSecretSuffix: String? = null,

    /** 增量同步游标（JSON，按实体类型分游标） */
    var syncCursors: String? = null,

    /** Sidecar 隧道状态 */
    var tunnelStatus: BridgeTunnelStatus = BridgeTunnelStatus.OFFLINE,

    /** Sidecar 最近一次心跳时间 */
    var lastHeartbeatAt: OffsetDateTime? = null,

    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
    var deletedAt: OffsetDateTime? = null,
) {
    fun isEnabled(): Boolean = status == 1 && deletedAt == null
    fun isDeleted(): Boolean = deletedAt != null
}
