package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonInclude

/**
 * 批量操作统一响应（REST 标准 R3 §1.1 批量定标）。
 *
 * 三形态（batch 创建 / batch-update / batch-delete）响应统一为本类型：
 * - `succeeded`：成功条目数组——创建/更新语义为资源 Resp 对象数组，删除语义为 uuid 字符串数组；
 * - `failed`：逐条失败明细（index 为请求体 items/uuids 下标，0-based），全部成功时为空数组。
 *
 * 默认逐条尽力（partial success）；需要全成全败语义的资源由该资源显式声明原子性
 * （原子失败走常规 4xx 错误体，不出本类型）。
 *
 * @author UIAM Team
 * @since 2026-10-03
 */
data class BatchResultResp(
    /** 成功条目（创建/更新 = Resp 对象；删除 = uuid 字符串） */
    val succeeded: List<Any> = emptyList(),
    /** 逐条失败明细；全部成功时为空数组 */
    val failed: List<Failure> = emptyList()
) {
    /**
     * 单条失败
     */
    @JsonInclude(JsonInclude.Include.ALWAYS)
    data class Failure(
        /** 请求体 items/uuids 下标（0-based） */
        val index: Int,
        /** 业务错误码（5 位分段码，见 ErrorCodeEnum） */
        val code: Int,
        /** 失败原因（诊断文本） */
        val msg: String
    )

    companion object {
        /** 全部成功（创建/更新：对象数组；删除：uuid 数组） */
        fun of(succeeded: List<Any>): BatchResultResp = BatchResultResp(succeeded = succeeded, failed = emptyList())
    }
}
