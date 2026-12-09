package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.NotNull
import net.uiam.core.domain.enums.bridge.BridgeEntityType

/**
 * 同步批次请求（Sidecar → POST /v1/bridge/sources/{sourceUuid}/sync-batches）
 *
 * `items` 为无类型 JSON 对象数组（各实体族的字段形状见规范 §4.3.B），
 * 条目内必填键由各实体 Handler 校验，单条失败不影响整批。
 *
 * @author UIAM Team
 */
data class BridgeSyncBatchReq(

    /** 挂靠的同步任务 uuid（可选；首个批次把 pending 任务推进 running） */
    @field:JsonProperty("sync_task_uuid")
    val syncTaskUuid: String? = null,

    /** 本批实体族：org / user / role / permission / role_assignment（单批单一实体族） */
    @field:NotNull(message = "实体类型不能为空")
    @field:JsonProperty("entity_type")
    val entityType: BridgeEntityType,

    /** 增量游标（null = 保持既有游标不变） */
    @field:JsonProperty("next_cursor")
    val nextCursor: String? = null,

    /** 本批条目（单批上限 500 条，服务端再校验） */
    @field:NotEmpty(message = "同步条目不能为空")
    @field:JsonProperty("items")
    val items: List<Map<String, Any?>>,
)
