package net.uiam.core.domain.convert

import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.RoleBriefResp
import net.uiam.core.domain.resp.UserDetailResp
import net.uiam.core.domain.resp.UserResp

/**
 * 用户 Entity/Resp 到 UserResp 的转换函数
 *
 * V2.0 更新：
 * - 使用单层 Membership 模型
 * - 支持从 Entity 和 Resp 两种类型转换
 *
 * @author UIAM Team
 * @since 2026-02-22
 */

// ================================ Resp 版本 ================================

/**
 * 将 MembershipResp 转换为 UserResp
 */
fun toUserResp(
    membership: MembershipResp
): UserResp {
    return UserResp(
        id = membership.id,
        internalId = membership.internalId,
        tenantId = membership.tenantId,
        internalTenantId = membership.internalTenantId,
        username = membership.username,
        nickname = null,
        realName = null,
        mobile = null,
        email = null,
        avatar = null,
        gender = null,
        status = membership.status,
        locked = 0,
        lastLoginTime = null,
        lastLoginIp = null,
        createdAt = membership.createdAt?.toLocalDateTime(),
        memberType = membership.memberType,
        externalId = membership.externalId
    )
}

// ================================ Entity 版本 ================================

/**
 * 将 MembershipEntity 转换为 UserResp
 */
fun toUserResp(
    membership: MembershipEntity,
    tenantUuid: String? = null
): UserResp {
    return UserResp(
        id = membership.uuid,
        internalId = membership.id,
        tenantId = tenantUuid,
        internalTenantId = membership.tenantId,
        username = membership.username,
        nickname = membership.displayName,
        realName = null,
        mobile = membership.phone,
        email = membership.email,
        avatar = membership.avatarUrl,
        gender = null,
        status = membership.status,
        locked = 0,
        lastLoginTime = null,
        lastLoginIp = null,
        createdAt = membership.createdAt?.toLocalDateTime(),
        memberType = membership.memberType,
        externalId = membership.externalId
    )
}

// ================================ Detail 版本 ================================

/**
 * 将 MembershipEntity 转换为 UserDetailResp（含角色、空间、凭证状态）
 */
fun toUserDetailResp(
    membership: MembershipEntity,
    tenantUuid: String? = null,
    spaceUuid: String? = null,
    spaceName: String? = null,
    roles: List<RoleBriefResp>? = null,
    hasPassword: Boolean = false
): UserDetailResp {
    return UserDetailResp(
        id = membership.uuid,
        internalId = membership.id,
        tenantId = tenantUuid,
        internalTenantId = membership.tenantId,
        spaceId = spaceUuid,
        internalSpaceId = membership.spaceId,
        username = membership.username,
        displayName = membership.displayName,
        email = membership.email,
        mobile = membership.phone,
        avatarUrl = membership.avatarUrl,
        memberType = membership.memberType,
        status = membership.status,
        isPrimary = membership.isPrimary,
        externalId = membership.externalId,
        spaceName = spaceName,
        roles = roles,
        hasPassword = hasPassword,
        createdAt = membership.createdAt?.toLocalDateTime(),
        updatedAt = membership.updatedAt?.toLocalDateTime()
    )
}
