package net.uiam.authz.domain.event

import java.time.OffsetDateTime

/**
 * 特权变更事件（privilege-anomaly P15）
 *
 * 角色赋/撤、角色权限增/删/清成功后由 authz 侧发布，audit 侧监听做确定性
 * 异常检测（自授权 / 高频授权 / 深夜授权 → privilege_escalation 告警）。
 * authz 不依赖 audit——跨模块走 Spring 事件解耦（沿 P11 LoginSucceededEvent 模式）。
 *
 * operatorId/tenantId 取发布时的 RequestContext，无上下文（系统任务）为 null，
 * 告警租户落全局哨兵 0。仅覆盖 USER 主体与角色权限变更；机器/组织主体的
 * 检测口径另行设计（见 spec 3.2 缺口记录）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
data class PrivilegeChangedEvent(
    /** 变更类型：GRANT_ROLE / REVOKE_ROLE / GRANT_PERMISSION / REVOKE_PERMISSION（对齐 AuditActionEnum） */
    val changeType: String,
    /** 操作者 RequestContext.getUserId()，无上下文 null */
    val operatorId: Long?,
    /** 操作者用户名，无上下文 null */
    val operatorUsername: String?,
    /** 主体类型：USER（角色被变更的成员）/ ROLE（权限被变更的角色） */
    val targetType: String,
    /** 主体内部 id：USER=成员内部 id；ROLE=被改权限的角色 id */
    val targetId: Long,
    /** USER 主体的 username（告警可读性），未知 null */
    val targetUsername: String?,
    /** GRANT/REVOKE_ROLE=被授予的角色 id；*_PERMISSION=被改权限的角色 id */
    val roleId: Long?,
    /** 角色 code（可读性），未知 null */
    val roleCode: String?,
    /** *_PERMISSION 变更涉及的权限数；角色类变更固定 1 */
    val permissionCount: Int,
    /** 主体归属租户 id；无上下文/未知 null（告警落全局哨兵 0） */
    val tenantId: Long?,
    val occurredAt: OffsetDateTime = OffsetDateTime.now()
)
