package net.uiam.bridge.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import java.io.Serializable

/**
 * 同步批次响应（POST /v1/bridge/sources/{sourceUuid}/sync-batches）
 *
 * 批次幂等落库的结果视图：逐条目计数 + 失败明细（index/external_id/code/message），
 * accepted_cursor 回显本批消费的游标。
 *
 * @author UIAM Team
 */
data class BridgeSyncBatchResp(

    /** 本批实体族 */
    @field:JsonProperty("entity_type")
    val entityType: BridgeEntityType,

    /** 已消费游标（回显请求的 next_cursor） */
    @field:JsonProperty("accepted_cursor")
    val acceptedCursor: String? = null,

    /** 逐条目结果计数 */
    @field:JsonProperty("counts")
    val counts: BridgeSyncCounts = BridgeSyncCounts(),

    /** 失败条目明细（按出现顺序） */
    @field:JsonProperty("failed")
    val failed: List<BridgeSyncFailure> = emptyList(),
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 批次计数（与同步任务 stats_json 的实体族计数器同构）。
 */
data class BridgeSyncCounts(

    /** 新建 */
    @field:JsonProperty("created")
    val created: Int = 0,

    /** 更新（含接管 adoption） */
    @field:JsonProperty("updated")
    val updated: Int = 0,

    /** 负载哈希未变，短路跳过 */
    @field:JsonProperty("unchanged")
    val unchanged: Int = 0,

    /** hybrid 下已 claim 的对象跳过 */
    @field:JsonProperty("skipped_claimed")
    val skippedClaimed: Int = 0,

    /** 失败（明细见 failed 数组） */
    @field:JsonProperty("failed")
    val failed: Int = 0,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}

/**
 * 失败条目明细（ ProblemException.code / message 原样透出；非业务异常归一 internal_error）。
 */
data class BridgeSyncFailure(

    /** 条目在 items 数组中的下标（0 起） */
    @field:JsonProperty("index")
    val index: Int,

    /** 条目外部标识（缺失时为 null） */
    @field:JsonProperty("external_id")
    val externalId: String? = null,

    /** 业务错误码（problem code） */
    @field:JsonProperty("code")
    val code: String,

    /** 失败文案 */
    @field:JsonProperty("message")
    val message: String? = null,
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
