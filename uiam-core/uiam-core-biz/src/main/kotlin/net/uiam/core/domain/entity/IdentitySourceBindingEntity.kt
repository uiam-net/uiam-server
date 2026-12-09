package net.uiam.core.domain.entity

import net.uiam.core.domain.enums.bridge.BridgeEntityType
import java.time.OffsetDateTime

/**
 * 身份源实体绑定实体
 *
 * ERP 外部实体与 UIAM 内部实体的映射（identity_source_bindings，桥接域）。
 * internal_id 语义按 [entityType] 判别：role_assignment 行指向 authz_subject_roles.id，
 * 其余类型指向对应内部实体的雪花 id。managed_by_source = true 的绑定对象对管理面只读。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class IdentitySourceBindingEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 所属租户ID */
    var tenantId: Long? = null,

    /** 所属空间ID */
    var spaceId: Long? = null,

    /** 身份源ID（identity_identity_sources.id） */
    var sourceId: Long? = null,

    /** 实体类型：org/user/role/permission/role_assignment */
    var entityType: BridgeEntityType? = null,

    /** ERP 侧外部实体标识 */
    var externalId: String? = null,

    /** UIAM 侧内部实体ID */
    var internalId: Long? = null,

    /** 是否由源端托管（erp_master 下为 true） */
    var managedBySource: Boolean = true,

    /** 最近一次同步负载哈希（变更检测） */
    var payloadHash: String? = null,

    /** 待解析的外部上级标识（接管/重建路径） */
    var pendingParentExternalId: String? = null,

    /** 待解析的外部主管标识（接管/重建路径） */
    var pendingLeaderExternalId: String? = null,

    /** 最近一次同步时间 */
    var lastSyncedAt: OffsetDateTime? = null,

    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
)
