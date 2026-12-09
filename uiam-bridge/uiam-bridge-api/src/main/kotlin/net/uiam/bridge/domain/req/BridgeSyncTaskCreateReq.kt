package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType

/**
 * Sidecar 拉取任务创建请求（Sidecar → POST /v1/bridge/sources/{uuid}/sync-tasks）
 *
 * @author UIAM Team
 */
data class BridgeSyncTaskCreateReq(

    /** 触发类型（Sidecar 只能声明 scheduled / startup，manual 由管理端接口内部指定） */
    @field:NotNull(message = "触发类型不能为空")
    @field:JsonProperty("trigger_type")
    val triggerType: BridgeSyncTriggerType,
)
