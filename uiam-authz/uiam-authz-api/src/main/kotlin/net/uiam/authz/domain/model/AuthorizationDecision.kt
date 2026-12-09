package net.uiam.authz.domain.model

import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.RemediationTypeEnum

/**
 * 授权判定结果（进程内 SPI 契约，非 wire DTO）
 *
 * 三值判定：[DecisionValue.NOT_APPLICABLE] 表示无策略命中；对"是否放行"的布尔投影
 * 统一为拒绝（fail-closed），但保留三值以支撑解释与调试端点。
 *
 * @param value 判定值
 * @param model 产出该判定的模型（路由层 fail-closed 时为 null）
 * @param reason 人读解释（解释/审计用）
 * @param matchedPolicyUuid 命中的策略/条目 uuid（ABAC/ACL；RBAC 恒 null）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthorizationDecision(
    val value: DecisionValue,
    val model: AuthzModelTypeEnum? = null,
    val reason: String? = null,
    val matchedPolicyUuid: String? = null,
    val remediation: RemediationTypeEnum = when (value) {
        DecisionValue.PERMIT -> RemediationTypeEnum.ALLOW
        DecisionValue.DENY, DecisionValue.NOT_APPLICABLE -> RemediationTypeEnum.DENY
    },
    val reasonCode: String? = null,
    val obligations: Map<String, Any?> = emptyMap(),
    val remediationData: Map<String, Any?> = emptyMap(),
) {

    /**
     * 判定值枚举
     */
    enum class DecisionValue {
        /** 允许 */
        PERMIT,

        /** 拒绝（策略显式拒绝） */
        DENY,

        /** 无策略命中（布尔投影为拒绝：fail-closed） */
        NOT_APPLICABLE,
    }

    companion object {
        /**
         * 允许
         */
        fun permit(model: AuthzModelTypeEnum?, reason: String): AuthorizationDecision =
            AuthorizationDecision(DecisionValue.PERMIT, model, reason)

        /**
         * 拒绝
         */
        fun deny(
            model: AuthzModelTypeEnum?,
            reason: String,
            matchedPolicyUuid: String? = null,
            reasonCode: String? = null,
        ): AuthorizationDecision =
            AuthorizationDecision(
                value = DecisionValue.DENY,
                model = model,
                reason = reason,
                matchedPolicyUuid = matchedPolicyUuid,
                remediation = RemediationTypeEnum.DENY,
                reasonCode = reasonCode,
            )

        /**
         * 需要动作级人工审批（HITL）
         */
        fun requireApproval(
            model: AuthzModelTypeEnum?,
            reason: String,
            matchedPolicyUuid: String? = null,
            reasonCode: String = "APPROVAL_REQUIRED",
            remediationData: Map<String, Any?> = emptyMap(),
        ): AuthorizationDecision =
            AuthorizationDecision(
                value = DecisionValue.DENY,
                model = model,
                reason = reason,
                matchedPolicyUuid = matchedPolicyUuid,
                remediation = RemediationTypeEnum.APPROVAL_REQUIRED,
                reasonCode = reasonCode,
                remediationData = remediationData,
            )

        /**
         * 需要第三方 3LO 授权
         */
        fun requireConsent(
            model: AuthzModelTypeEnum?,
            reason: String,
            reasonCode: String = "CONSENT_REQUIRED",
            remediationData: Map<String, Any?> = emptyMap(),
        ): AuthorizationDecision =
            AuthorizationDecision(
                value = DecisionValue.DENY,
                model = model,
                reason = reason,
                remediation = RemediationTypeEnum.CONSENT_REQUIRED,
                reasonCode = reasonCode,
                remediationData = remediationData,
            )

        /**
         * 行为预算/频次熔断
         */
        fun budgetExceeded(
            model: AuthzModelTypeEnum?,
            reason: String,
            reasonCode: String = "BUDGET_EXCEEDED",
            remediationData: Map<String, Any?> = emptyMap(),
        ): AuthorizationDecision =
            AuthorizationDecision(
                value = DecisionValue.DENY,
                model = model,
                reason = reason,
                remediation = RemediationTypeEnum.BUDGET_EXCEEDED,
                reasonCode = reasonCode,
                remediationData = remediationData,
            )

        /**
         * 无策略命中
         */
        fun notApplicable(model: AuthzModelTypeEnum?, reason: String): AuthorizationDecision =
            AuthorizationDecision(DecisionValue.NOT_APPLICABLE, model, reason)
    }
}
