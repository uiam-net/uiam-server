package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull

/**
 * 回写事件回执请求（Sidecar → POST /v1/bridge/sources/{uuid}/writeback-events/{eventUuid}/ack）
 *
 * adapter 执行回写后回执：`applied = true` 表示该事件已幂等应用到 legacy ERP
 * （UIAM 侧置 delivered）；`applied = false` 表示应用失败，UIAM 按退避重排。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class BridgeWritebackAckReq(

    /** 适配器是否已应用该事件（幂等 upsert 语义；false = 应用失败需重试） */
    @field:NotNull(message = "applied 不能为空")
    @field:JsonProperty("applied")
    val applied: Boolean,

    /** 适配器侧外部实体标识（UIAM 新建对象经回写在 ERP 拿到 id 后回填，可空） */
    @field:JsonProperty("external_id")
    val externalId: String? = null,

    /** 适配器侧失败原因（applied = false 时截断到 500 字符入 last_error，可空） */
    @field:JsonProperty("error_message")
    val errorMessage: String? = null,
)
