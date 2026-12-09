package net.uiam.core.domain.entity

import java.time.OffsetDateTime

/**
 * 身份源同步任务实体
 *
 * 同步执行留痕与统计（identity_source_sync_tasks，桥接域）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class IdentitySourceSyncTaskEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 所属租户ID */
    var tenantId: Long? = null,

    /** 身份源ID（identity_identity_sources.id） */
    var sourceId: Long? = null,

    /** 触发类型：manual/scheduled/webhook */
    var triggerType: String? = null,

    /** 任务状态：pending/running/succeeded/failed */
    var status: String? = null,

    /** 同步统计（JSON，按实体族的 created/updated/skipped 计数） */
    var statsJson: String? = null,

    /** 失败摘要（终态回写） */
    var errorSummary: String? = null,

    /** 开始时间 */
    var startedAt: OffsetDateTime? = null,

    /** 结束时间（终态盖写） */
    var finishedAt: OffsetDateTime? = null,

    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null,
)
