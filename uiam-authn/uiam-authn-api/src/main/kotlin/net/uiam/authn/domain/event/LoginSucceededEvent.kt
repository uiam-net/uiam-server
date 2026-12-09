package net.uiam.authn.domain.event

import net.uiam.authn.domain.enums.LoginTypeEnum
import java.time.OffsetDateTime

/**
 * 账密登录成功事件（login-anomaly P11）
 *
 * performLogin（全部登录路径的汇合点）密码验证通过后发布，audit 侧监听做
 * 位置异常检测（新 IP / 异地首次登录 → abnormal_location 告警）。
 * authn 不依赖 audit——跨模块走 Spring 事件解耦（沿 P6 IpBlacklistHitEvent 模式）。
 *
 * tenantId / identityId 为登录成功时已知的租户内 id 与 membership 内部 id；
 * 无租户上下文时为 null（告警落全局哨兵 0）。
 *
 * loginType / provider 区分登录通道：null 表示账密登录（历史默认路径，发布点
 * 不回填）；社交登录发布点带 LoginTypeEnum.SOCIAL 与连接器类型（weapp/github…），
 * 供风险评分按通道区分信号来源。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class LoginSucceededEvent(
    /** 登录标识（用户名/邮箱/手机号；社交登录为 "{connectorType}:{providerUserId}"） */
    val identifier: String,
    /** 登录成功的 username（membership.username，可能为 null） */
    val username: String?,
    /** 判定时已知的租户内 id；无租户上下文为 null */
    val tenantId: Long?,
    /** 登录成功的 membership 内部 id（告警 identityId 语义） */
    val identityId: Long?,
    /** 登录来源 IP */
    val clientIp: String?,
    /** 来源 User-Agent（可能为 null） */
    val userAgent: String?,
    /** 登录通道；null = 账密登录（历史默认） */
    val loginType: LoginTypeEnum? = null,
    /** 社交连接器类型（weapp/github/weoa…）；非社交登录为 null */
    val provider: String? = null,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
