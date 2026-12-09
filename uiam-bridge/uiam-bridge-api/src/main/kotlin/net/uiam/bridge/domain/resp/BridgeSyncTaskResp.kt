package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * 同步任务响应（identity_source_sync_tasks 出网视图）
 *
 * @author UIAM Team
 */
data class BridgeSyncTaskResp(

    /** 任务 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** 触发类型：scheduled / manual / startup */
    @field:JsonProperty("trigger_type")
    val triggerType: BridgeSyncTriggerType,

    /** 任务状态：pending / running / succeeded / partial_failed / failed */
    @field:JsonProperty("status")
    val status: BridgeSyncTaskStatus,

    /** 分实体族统计（entity_type → {created/updated/unchanged/skipped_claimed/failed}） */
    @field:JsonProperty("stats")
    val stats: Map<String, Map<String, Int>>? = null,

    /** 失败摘要（终态回写） */
    @field:JsonProperty("error_summary")
    val errorSummary: String? = null,

    /** 创建人 uuid（系统触发为 null） */
    @field:JsonProperty("created_by")
    val createdBy: String? = null,

    /** 开始时间（Sidecar 领取时进入 running） */
    @field:JsonProperty("started_at")
    val startedAt: OffsetDateTime? = null,

    /** 结束时间（终态盖写） */
    @field:JsonProperty("finished_at")
    val finishedAt: OffsetDateTime? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    @field:JsonProperty("updated_at")
    val updatedAt: OffsetDateTime? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
