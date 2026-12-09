package net.uiam.core.service.space

import net.uiam.core.domain.enums.Feature

/**
 * 空间功能特性服务
 *
 * 检查特定空间是否启用了某个功能特性。
 * 根据空间模式（EIAM/CIAM）和 SpaceEntity 的 enable* 字段判断。
 *
 * @author UIAM Team
 * @since 2026-04-22
 */
interface ISpaceFeatureService {

    /**
     * 检查指定空间是否启用了某个功能特性
     */
    fun isFeatureEnabled(spaceId: Long, feature: Feature): Boolean

    /**
     * 断言指定空间启用了某个功能特性，未启用时抛出异常
     */
    fun assertFeatureEnabled(spaceId: Long, feature: Feature)

    /**
     * 获取指定空间已启用的所有功能特性
     */
    fun getEnabledFeatures(spaceId: Long): Set<Feature>
}
