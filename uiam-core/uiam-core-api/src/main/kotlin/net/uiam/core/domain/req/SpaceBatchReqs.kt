package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 批量创建空间请求（REST 标准 R3 §1.1 batch 包键形态）。
 *
 * 兼容窗口：裸数组 body（旧形态）由控制器读入后包键转换（见 SpaceController.batchCreate）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class SpaceBatchCreateReq(
    @field:JsonProperty("items")
    val items: List<SpaceCreateReq>
)

/**
 * 批量删除空间请求（REST 标准 R3 §1.1 batch-delete 形态）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class SpaceBatchDeleteReq(
    @field:JsonProperty("uuids")
    val uuids: List<String>
)

