package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.bridge.domain.enums.BridgeWritebackStatus

/**
 * 回写事件回执响应（POST /v1/bridge/sources/{uuid}/writeback-events/{eventUuid}/ack）
 *
 * 回执后事件状态的 wire 视图（终态事件幂等回显，不重复应用）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class BridgeWritebackAckResp(

    /** 回写事件 uuid（回显） */
    @field:JsonProperty("event_uuid")
    val eventUuid: String,

    /** 回执后状态：pending / delivered / dead_letter */
    @field:JsonProperty("status")
    val status: BridgeWritebackStatus,
)
