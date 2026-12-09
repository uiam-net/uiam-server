package net.uiam.authn.service.impl

import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.domain.resp.PasswordValidateResp
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.service.user.ISpaceService
import org.springframework.stereotype.Service

/**
 * 空间密码策略服务实现
 *
 * 从数据库读取空间级别的密码策略配置
 * 支持缓存以提高性能
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class SpacePasswordPolicyServiceImpl(
    private val spaceService: ISpaceService,
    private val spaceRepository: SpaceRepository
) : ISpacePasswordPolicyService {

    /**
     * 获取空间的密码策略配置
     *
     * @param spaceId 空间 ID
     * @return 密码策略配置，如果空间不存在则返回默认策略
     */
    override fun getPolicy(spaceId: Long?): SpacePasswordPolicy {
        if (spaceId == null) {
            return SpacePasswordPolicy.default()
        }

        val spaceResp = spaceService.getById(spaceId)
            ?: return SpacePasswordPolicy.default()

        // 从 Resp 获取 Entity 以访问密码策略字段
        val space = spaceRepository.findSpaceById(spaceId)
            ?: return SpacePasswordPolicy.default()

        return fromSpaceEntity(space)
    }

    /**
     * 验证密码是否符合策略
     *
     * @param spaceId 空间 ID
     * @param password 待验证的密码
     * @param username 用户名（用于检查密码是否包含用户名）
     * @return 验证结果
     */
    override fun validatePassword(spaceId: Long?, password: String, username: String?): PasswordValidateResp {
        val policy = getPolicy(spaceId)
        // 使用 SpacePasswordPolicy 类中已有的 validate 方法
        return policy.validate(password, username ?: "")
    }

    /**
     * 从 SpaceEntity 转换为 SpacePasswordPolicy
     */
    private fun fromSpaceEntity(space: SpaceEntity): SpacePasswordPolicy {
        return SpacePasswordPolicy(
            minLength = space.passwordMinLength,
            maxLength = space.passwordMaxLength,
            requireUppercase = space.passwordRequireUppercase,
            requireLowercase = space.passwordRequireLowercase,
            requireDigit = space.passwordRequireDigit,
            requireSpecial = space.passwordRequireSpecial,
            bcryptStrength = space.passwordBcryptStrength.coerceIn(4, 31),
            historyCount = space.passwordHistoryCount,
            expireDays = space.passwordExpireDays,
            expireReminderDays = space.passwordExpireReminderDays,
            forbidUsername = space.passwordForbidUsername,
            forbidCommon = space.passwordForbidCommon
        )
    }
}
