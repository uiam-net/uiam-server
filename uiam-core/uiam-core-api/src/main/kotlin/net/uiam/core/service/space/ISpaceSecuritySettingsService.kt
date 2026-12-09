package net.uiam.core.service.space

import net.uiam.core.domain.req.SpaceSecuritySettingsUpdateReq
import net.uiam.core.domain.resp.SpaceSecuritySettingsResp

/**
 * 空间安全设置服务接口
 *
 * @description
 * 提供空间级别的安全策略管理功能：
 * - 查询空间安全设置（聚合继承关系）
 * - 更新空间安全设置（检查覆盖权限）
 *
 * @note
 * - 密码策略从 SpaceEntity 字段读取（已有 SpacePasswordPolicyService）
 * - 登录风控/会话策略从 tenant_configs 读取（空间配置）
 * - 聚合时遵循优先级：空间覆盖 > 租户基线 > 系统默认
 *
 * @since 2026-03-22
 */
interface ISpaceSecuritySettingsService {

    /**
     * 获取空间安全设置
     *
     * @param spaceId 空间 ID
     * @return 空间安全设置，如果空间不存在则返回 null
     */
    fun getSpaceSecuritySettings(spaceId: Long): SpaceSecuritySettingsResp?

    /**
     * 获取当前空间安全设置（从 RequestContext 读取）
     *
     * @return 当前空间安全设置
     * @throws NoSuchElementException 如果当前空间不存在
     */
    fun getCurrentSpaceSecuritySettings(): SpaceSecuritySettingsResp

    /**
     * 更新空间安全设置
     *
     * @param spaceId 空间 ID
     * @param request 更新请求
     * @return 更新后的空间安全设置
     * @throws IllegalArgumentException 如果租户不允许覆盖该策略
     */
    fun updateSpaceSecuritySettings(spaceId: Long, request: SpaceSecuritySettingsUpdateReq): SpaceSecuritySettingsResp

    /**
     * 更新当前空间安全设置（从 RequestContext 读取）
     *
     * @param request 更新请求
     * @return 更新后的空间安全设置
     */
    fun updateCurrentSpaceSecuritySettings(request: SpaceSecuritySettingsUpdateReq): SpaceSecuritySettingsResp

    /**
     * 恢复空间策略为租户默认值
     *
     * @description
     * 删除空间的自定义策略配置，恢复为继承租户基线
     *
     * @param spaceId 空间 ID
     * @param policyType 策略类型：passwordPolicy | loginRiskPolicy | sessionPolicy
     * @return 更新后的空间安全设置
     * @throws IllegalArgumentException 如果策略类型不支持
     */
    fun resetSpacePolicy(spaceId: Long, policyType: String): SpaceSecuritySettingsResp

    /**
     * 恢复当前空间策略为租户默认值（从 RequestContext 读取）
     *
     * @param policyType 策略类型：passwordPolicy | loginRiskPolicy | sessionPolicy
     * @return 更新后的空间安全设置
     */
    fun resetCurrentSpacePolicy(policyType: String): SpaceSecuritySettingsResp
}
