package net.uiam.authz.domain.enums

/**
 * 统一机器可执行裁决协议（Remediation Protocol，ADR-3）。
 *
 * 所有授权决策点（统一 PDP / 网关 / 2B 出站决策 / HITL）统一输出 5 态：
 * - [ALLOW]：放行（可附 obligations）；
 * - [DENY]：拒绝（带 reasonCode）；
 * - [CONSENT_REQUIRED]：需用户完成第三方 3LO 授权（带 consent_url）；
 * - [APPROVAL_REQUIRED]：需人工审批高危动作（带 approval_id / approval_url）；
 * - [BUDGET_EXCEEDED]：行为预算/频次熔断（带 retry_after）。
 */
enum class RemediationTypeEnum {
    ALLOW,
    DENY,
    CONSENT_REQUIRED,
    APPROVAL_REQUIRED,
    BUDGET_EXCEEDED
}
