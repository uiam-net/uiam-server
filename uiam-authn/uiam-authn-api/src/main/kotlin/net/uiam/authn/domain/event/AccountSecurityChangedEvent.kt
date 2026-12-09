package net.uiam.authn.domain.event

import java.time.OffsetDateTime

/**
 * 账号安全敏感变更事件（account-anomaly S3）
 *
 * 密码变更（全部路径的唯一漏斗 updatePassword）与 MFA 因子移除
 * （removeFactor/disableMfa/passkey deleteCredential）成功后由 authn 侧发布，
 * audit 侧监听做确定性异常检测（立即告警 / 高频变更 / 深夜变更 → account_anomaly 告警）。
 * authn 不依赖 audit——跨模块走 Spring 事件解耦（沿 P11/P15 模式）。
 *
 * operatorId 取发布时 RequestContext：自助操作=本人，管理员重置=管理员；
 * 无上下文（系统任务）为 null，告警租户落全局哨兵 0。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class AccountSecurityChangedEvent(
    /** 变更类型：PASSWORD_CHANGED / MFA_FACTOR_REMOVED */
    val changeType: String,
    /** 目标成员内部 id（membershipId 语义）；未知 null */
    val userId: Long?,
    /** 目标用户名（密码类事件取 credential.identifier），未知 null */
    val username: String?,
    /** 操作者 RequestContext.getUserId()，无上下文 null */
    val operatorId: Long?,
    /** 操作者用户名，无上下文 null */
    val operatorUsername: String?,
    /** 补充事实：MFA 因子类型（TOTP/SMS/EMAIL）/"passkey"/"all" 等 */
    val detail: String?,
    /** 目标归属租户 id；未知 null（告警落全局哨兵 0） */
    val tenantId: Long?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
