package net.uiam.core.domain.model

import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.SpaceStatusEnum
import net.uiam.core.domain.enums.TenantStatusEnum
import java.time.OffsetDateTime

/**
 * 状态转换扩展函数
 *
 * 提供从实体类到状态枚举的转换逻辑
 *
 * @author UIAM Team
 */

/**
 * 从 Space 实体解析状态
 */
fun SpaceEntity.toStatusEnum(): SpaceStatusEnum {
    return if (isSuspended == true) {
        SpaceStatusEnum.SUSPENDED
    } else if (status == 0) {
        SpaceStatusEnum.DISABLED
    } else {
        SpaceStatusEnum.ACTIVE
    }
}

/**
 * 从 Tenant 实体解析状态
 */
fun TenantEntity.toStatusEnum(): TenantStatusEnum {
    // 优先检查是否过期
    if (expireTime != null && expireTime!!.isBefore(OffsetDateTime.now())) {
        return TenantStatusEnum.EXPIRED
    }

    // 根据 status 判断：0-禁用(SUSPENDED)，1-启用(ACTIVE)
    return if (status == 0) {
        TenantStatusEnum.SUSPENDED
    } else {
        TenantStatusEnum.ACTIVE
    }
}
