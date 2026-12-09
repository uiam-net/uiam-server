package net.uiam.agent.domain.ref

/**
 * Agent AIC 引用（AIC 编码 + 当前状态，Ref 通用形态）。
 *
 * AIC（Agent Identity Credential）是 Agent 的对外自然键：
 * `aic` 为外部可见标识字符串，`status` 为当前状态值。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
data class AicRef(
    val aic: String? = null,
    val status: String? = null,
)
