package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 模板配置校验响应（实例化前的连接探测结果）
 *
 * Task 3 为固定桩实现（ok=false + 占位 check）；真实连接探测（Task 8）替换实现，
 * 本契约形状不变：checks 聚合每一项探测的 name/ok/message。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Schema(description = "模板配置校验结果（连接探测）")
data class TemplateVerifyResp(
    @field:Schema(description = "整体校验是否通过（全部 check 通过才算 true）")
    @field:JsonProperty("ok")
    val ok: Boolean,

    @field:Schema(description = "逐项探测结果")
    @field:JsonProperty("checks")
    val checks: List<TemplateCheck> = emptyList(),
)

/**
 * 单项探测结果
 */
@Schema(description = "模板配置单项探测结果")
data class TemplateCheck(
    @field:Schema(description = "探测项名称（如 connection）", example = "connection")
    @field:JsonProperty("name")
    val name: String,

    @field:Schema(description = "该项是否通过")
    @field:JsonProperty("ok")
    val ok: Boolean,

    @field:Schema(description = "失败原因/说明（可空）")
    @field:JsonProperty("message")
    val message: String? = null,
)
