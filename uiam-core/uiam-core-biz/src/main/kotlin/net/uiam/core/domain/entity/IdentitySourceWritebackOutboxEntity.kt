package net.uiam.core.domain.entity

import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.BridgeWritebackOperation
import java.time.OffsetDateTime

/**
 * 身份源回写发件箱实体
 *
 * UIAM 向 ERP 源的出站事件（identity_source_writeback_outbox，桥接域）。
 * uuid 兼任下游 event_uuid（幂等消费键）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class IdentitySourceWritebackOutboxEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 所属租户ID */
    var tenantId: Long? = null,

    /** 身份源ID（identity_identity_sources.id） */
    var sourceId: Long? = null,

    /** 实体类型：org/user/role/permission/role_assignment */
    var entityType: BridgeEntityType? = null,

    /** 操作类型：upsert/disable/delete */
    var operation: BridgeWritebackOperation? = null,

    /** ERP 侧外部实体标识（delete 时可能为空） */
    var externalId: String? = null,

    /** UIAM 侧内部实体ID */
    var internalId: Long? = null,

    /** 回写负载（JSON，源端 schema 投影） */
    var payloadJson: String? = null,

    /** 投递状态：pending/sent/failed/dead */
    var status: String? = null,

    /** 已重试次数 */
    var retryCount: Int = 0,

    /** 下次重试时间（退避调度键） */
    var nextRetryAt: OffsetDateTime? = null,

    /** 最近一次投递失败原因 */
    var lastError: String? = null,

    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
)
