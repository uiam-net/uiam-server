package net.uiam.authn.event

/**
 * Token 批量撤销事件（integration-scenarios 036/096）
 *
 * 成员禁用（018）、应用停用/删除（024）、管理端吊销全部 token（036）时发布。
 * Webhook 监听器据此推送 `token.revoked`，资源侧（外部应用）可联动清理本地
 * 验签缓存——uiam 侧黑名单 + 资源侧缓存失效双向闭环。
 *
 * AFTER_COMMIT 异步消费，上下文字段必须自带，不依赖 RequestContext ThreadLocal。
 *
 * @property tenantId 归属租户 id（webhook 投递 scope）
 * @property tenantCode 租户 code（消费方 join key）
 * @property subjectType 撤销主体类型：member / application
 * @property subjectUuid 主体 uuid（membership uuid 或 application uuid，只发标识不发原文）
 * @property revokedCount 撤销的授权记录条数
 * @property reason 撤销原因：member_disabled / application_suspended / application_deleted / admin_revoke
 *
 * @author UIAM Team
 */
data class TokenRevokedEvent(
    val tenantId: Long,
    val tenantCode: String?,
    val subjectType: String,
    val subjectUuid: String?,
    val revokedCount: Int,
    val reason: String,
    val occurredAt: java.time.OffsetDateTime = java.time.OffsetDateTime.now()
)
