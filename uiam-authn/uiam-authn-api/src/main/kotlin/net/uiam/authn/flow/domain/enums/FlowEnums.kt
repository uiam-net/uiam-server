package net.uiam.authn.flow.domain.enums

/** flow 用途分类（spec §四；v1 仅 AUTHENTICATION，其余预留） */
enum class FlowDesignationEnum { AUTHENTICATION }

/** stage 类型（spec §6.2） */
enum class StageTypeEnum { IDENTIFICATION, MFA_VALIDATE, TENANT_SELECTION, METHOD_CHOOSER }

/** policy 挂载语义：REQUIRE 不满足→跳过该 binding；DENY 不满足→终止 flow（spec §七） */
enum class PolicyModeEnum { REQUIRE, DENY }

/** flow 会话状态（wire 值即枚举名） */
enum class FlowStateEnum { PENDING, COMPLETED, DENIED }

/** 会话内证据（spec §三） */
enum class AuthnEvidenceEnum { PASSWORD_PASSED, PRIMARY_FACTOR_PASSED, MFA_PASSED, TENANT_SELECTED }

/** METHOD_CHOOSER 可选项类型 */
enum class FlowMethodTypeEnum(val wire: String) {
    PASSWORD("password"), SOCIAL("social"), PASSKEY("passkey"), QR("qr");
}
