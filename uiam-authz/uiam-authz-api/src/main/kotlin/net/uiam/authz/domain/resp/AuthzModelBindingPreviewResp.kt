package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 模型切换预检结果（dry-run，不落库）
 *
 * 供管理界面在绑定确认弹层展示目标模型的就绪度与语义变化提示。
 * 目标模型与当前一致时 `switching` 为 false，提示列表仍返回（展示现状）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthzModelBindingPreviewResp(

    /** 空间简引 */
    @field:JsonProperty("space")
    val space: AuthzSpaceBrief? = null,

    /** 当前生效模型 */
    @field:JsonProperty("current_model")
    val currentModel: String? = null,

    /** 目标模型（请求给出） */
    @field:JsonProperty("target_model")
    val targetModel: String? = null,

    /** 是否真在切换（目标 ≠ 当前） */
    @field:JsonProperty("switching")
    val switching: Boolean? = null,

    /** 目标模型作用域内就绪的 ABAC 策略数（目标为 abac 时有意义） */
    @field:JsonProperty("abac_policy_count")
    val abacPolicyCount: Int? = null,

    /** 目标资源面就绪的 ACL 条目数（提示性质：ACL 按资源定位，此为全租户存量） */
    @field:JsonProperty("acl_entry_count")
    val aclEntryCount: Int? = null,

    /**
     * 提示列表（面向管理员的就绪度/风险说明，i18n 文案由服务端生成）：
     * 切到 abac 且 0 策略 → fail-closed 全拒警示；切离 rbac → authorities 快路径
     * 不再生效的语义变化说明等
     */
    @field:JsonProperty("notices")
    val notices: List<String> = emptyList(),
) : Serializable
