package net.uiam.core.domain.event

/**
 * 租户创建事件
 *
 * 当租户创建成功后发布，用于触发后续初始化操作（默认应用、membership 等）
 *
 * @property tenantId 租户 ID
 * @property tenantCode 租户代码
 * @property adminIdentityId 管理员身份 ID（可能为空）
 * @property defaultSpaceId 默认空间 ID（可能为空）
 *
 * @author UIAM Team
 */
data class TenantCreatedEvent(
    val tenantId: Long,
    val tenantCode: String?,
    val adminIdentityId: Long?,
    val defaultSpaceId: String?
)
