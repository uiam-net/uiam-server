package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * Sidecar 启动清单响应（GET /v1/bridge/sources/{uuid}/manifest）
 *
 * Sidecar 连上后拉取一次：当前主权模式、两个功能开关与增量游标基线。
 *
 * @author UIAM Team
 */
data class BridgeManifestResp(

    /** 身份源 uuid */
    @field:JsonProperty("source_uuid")
    val sourceUuid: String,

    /** 租户代码 */
    @field:JsonProperty("tenant_code")
    val tenantCode: String,

    /** 归属空间 uuid（租户级源为 null） */
    @field:JsonProperty("space_uuid")
    val spaceUuid: String? = null,

    /** 主权模式 */
    @field:JsonProperty("sovereignty_mode")
    val sovereigntyMode: SovereigntyMode,

    /** 是否启用透传认证 */
    @field:JsonProperty("pass_through_auth_enabled")
    val passThroughAuthEnabled: Boolean,

    /** 是否启用向 ERP 源回写 */
    @field:JsonProperty("writeback_enabled")
    val writebackEnabled: Boolean,

    /** 增量同步游标（按实体类型分游标；null = 首次全量） */
    @field:JsonProperty("sync_cursors")
    val syncCursors: Map<String, String>? = null,

    /** 服务端时间（Sidecar 时钟对齐基线） */
    @field:JsonProperty("server_time")
    val serverTime: OffsetDateTime,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
