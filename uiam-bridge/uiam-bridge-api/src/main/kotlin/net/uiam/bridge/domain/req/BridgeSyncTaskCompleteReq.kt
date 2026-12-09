package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus

/**
 * 同步任务完结回执请求（Sidecar → POST /v1/bridge/sources/{uuid}/sync-tasks/{taskUuid}/complete）
 *
 * @author UIAM Team
 */
data class BridgeSyncTaskCompleteReq(

    /** 终态：succeeded / partial_failed / failed */
    @field:NotNull(message = "任务状态不能为空")
    @field:JsonProperty("status")
    val status: BridgeSyncTaskStatus,

    /** 分实体族统计（entity_type → {created/updated/unchanged/skipped_claimed/failed}） */
    @field:JsonProperty("stats")
    val stats: Map<String, Map<String, Int>>? = null,

    /** 失败摘要（终态回写，服务端截断到 1000 字符） */
    @field:JsonProperty("error_summary")
    val errorSummary: String? = null,
)
