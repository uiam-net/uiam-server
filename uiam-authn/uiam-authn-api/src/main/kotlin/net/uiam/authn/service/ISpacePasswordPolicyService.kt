package net.uiam.authn.service

import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.domain.resp.PasswordValidateResp

/**
 * 空间密码策略服务接口
 *
 * 提供空间级别的密码策略配置查询和验证
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ISpacePasswordPolicyService {

    /**
     * 获取空间的密码策略配置
     *
     * @param spaceId 空间 ID
     * @return 密码策略配置，如果空间不存在则返回默认策略
     */
    fun getPolicy(spaceId: Long?): SpacePasswordPolicy

    /**
     * 验证密码是否符合策略
     *
     * @param spaceId 空间 ID
     * @param password 待验证的密码
     * @param username 用户名（用于检查密码是否包含用户名）
     * @return 验证结果
     */
    fun validatePassword(spaceId: Long?, password: String, username: String?): PasswordValidateResp
}
