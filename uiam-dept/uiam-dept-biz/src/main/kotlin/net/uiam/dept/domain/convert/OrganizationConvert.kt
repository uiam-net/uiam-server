package net.uiam.dept.domain.convert

import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import net.uiam.dept.domain.resp.OrganizationResp

fun OrganizationEntity.toResp(
    resolveTenantUuid: (Long) -> String?,
    resolveOrganizationUuid: (Long) -> String?,
    resolveLeaderUuid: (Long) -> String?
): OrganizationResp {
    return OrganizationResp(
        id = requireOrganizationUuid(this),
        internalId = this.id,
        tenantId = this.tenantId?.let(resolveTenantUuid),
        internalTenantId = this.tenantId,
        parentId = this.parentId?.let(resolveOrganizationUuid),
        internalParentId = this.parentId,
        type = this.type?.let { OrganizationTypeEnum.valueOf(it.name) },
        code = this.code,
        name = this.name,
        description = this.description,
        leaderId = this.leaderId?.let(resolveLeaderUuid),
        internalLeaderId = this.leaderId,
        parentPath = translateOrganizationPath(this.parentPath, resolveOrganizationUuid),
        treePath = translateOrganizationPath(this.treePath, resolveOrganizationUuid),
        path = translateOrganizationPath(this.path, resolveOrganizationUuid),
        level = this.level,
        sortOrder = this.sortOrder,
        status = this.status,
        quotaMaxUsers = this.quotaMaxUsers,
        quotaMaxDepts = this.quotaMaxDepts,
        createdAt = this.createdAt,
        updatedAt = this.updatedAt
    )
}

fun requireOrganizationUuid(entity: OrganizationEntity): String {
    return entity.uuid ?: throw IllegalStateException("Organization UUID 为空: ${entity.id ?: "unknown"}")
}

fun translateOrganizationPath(
    rawPath: String?,
    resolveOrganizationUuid: (Long) -> String?
): String? {
    if (rawPath.isNullOrBlank()) {
        return rawPath
    }

    val translatedIds = rawPath.split("/")
        .filter { it.isNotBlank() }
        .mapNotNull { segment -> segment.toLongOrNull()?.let(resolveOrganizationUuid) }

    if (translatedIds.isEmpty()) {
        return null
    }

    return "/${translatedIds.joinToString("/")}/"
}
