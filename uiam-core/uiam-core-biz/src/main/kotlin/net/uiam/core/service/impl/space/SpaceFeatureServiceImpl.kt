package net.uiam.core.service.impl.space

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.space.ISpaceFeatureService
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service

/**
 * 空间功能特性服务实现
 *
 * 读取 SpaceEntity 的 enable* 字段和 mode 字段判断功能是否启用。
 * 当 enable* 字段为 null 时，根据 mode 使用 Feature 枚举中定义的默认值。
 *
 * @author UIAM Team
 * @since 2026-04-22
 */
@Service
class SpaceFeatureServiceImpl(
    private val spaceRepository: SpaceRepository
) : ISpaceFeatureService {

    private val logger = LoggerFactory.getLogger(SpaceFeatureServiceImpl::class.java)

    override fun isFeatureEnabled(spaceId: Long, feature: Feature): Boolean {
        val space = spaceRepository.findSpaceById(spaceId)
        if (space == null) {
            logger.warn("Space not found for feature check: spaceId={}, feature={}", spaceId, feature)
            return false
        }

        val isEIAM = space.mode?.lowercase() == "eiam"

        return when (feature) {
            Feature.ORGANIZATION -> space.enableOrganization
            Feature.SELF_REGISTRATION -> space.enableSelfRegistration
            Feature.SOCIAL_LOGIN -> space.enableSocialLogin
            Feature.POSITION_ACCOUNT -> isEIAM
            Feature.EXTERNAL_MEMBER -> isEIAM
            Feature.USER_GROUP -> true
        }
    }

    override fun assertFeatureEnabled(spaceId: Long, feature: Feature) {
        if (!isFeatureEnabled(spaceId, feature)) {
            throwError(
                ErrorCodeEnum.FEATURE_DISABLED,
                "功能 '${feature.description}' 在当前空间未启用"
            )
        }
    }

    override fun getEnabledFeatures(spaceId: Long): Set<Feature> {
        return Feature.entries.filter { isFeatureEnabled(spaceId, it) }.toSet()
    }
}
