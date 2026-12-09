package net.uiam.bridge.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull
import net.uiam.core.domain.enums.bridge.SovereigntyMode

/**
 * 身份源主权切换请求（POST /admv1/identity-sources/{uuid}/sovereignty-transition）
 *
 * 三阶段主权状态机（spec §主权状态机）：
 * - `erp_master → hybrid`、`hybrid → erp_master`、`hybrid → uiam_master` 直接放行；
 * - `uiam_master → hybrid` 仅平台紧急回退，必须显式携带 force=true；
 * - 其余（含 erp_master 直跳 uiam_master、原模式原样重切）→ 409 `sovereignty_transition_invalid`。
 *
 * @author UIAM Team
 */
data class SovereigntyTransitionReq(

    /** 目标主权模式 */
    @field:NotNull(message = "目标主权模式不能为空")
    @field:JsonProperty("target_mode")
    val targetMode: SovereigntyMode,

    /** 是否同时开关回写（null = 保持现状；true 要求切换后的模式 ≠ erp_master） */
    @field:JsonProperty("writeback_enabled")
    val writebackEnabled: Boolean? = null,

    /** `uiam_master → hybrid` 紧急回退的显式确认参数 */
    @field:JsonProperty("force")
    val force: Boolean = false,
)
