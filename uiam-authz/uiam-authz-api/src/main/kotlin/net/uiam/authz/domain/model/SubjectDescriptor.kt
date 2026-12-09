package net.uiam.authz.domain.model

/**
 * 授权主体描述（进程内 SPI 契约，非 wire DTO）
 *
 * @param userId 主体内部 id（USER/MACHINE 主体为 identity_memberships.id）
 * @param attributes 主体属性快照（由 AttributeContributor 组装），ABAC 条件经
 *   `subject.xxx` 命名空间访问；约定 `organizationIds`/`groupIds` 为 `List<Long>`
 *   供 ACL 组织/组条目匹配
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class SubjectDescriptor(
    val userId: Long,
    val attributes: Map<String, Any?> = emptyMap(),
)
