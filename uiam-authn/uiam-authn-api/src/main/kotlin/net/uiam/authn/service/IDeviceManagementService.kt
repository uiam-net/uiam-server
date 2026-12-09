package net.uiam.authn.service

import net.uiam.authn.domain.resp.DevicePolicyResp
import net.uiam.authn.domain.resp.UserDeviceResp
import jakarta.servlet.http.HttpServletRequest

/**
 * 设备管理服务接口
 *
 * 提供设备策略管理、设备登录检查、设备吊销等功能
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
interface IDeviceManagementService {

    /**
     * 检查并处理设备登录
     *
     * @param tenantId 租户ID
     * @param userId 用户ID
     * @param request HTTP请求
     * @return 设备响应（如果不允许登录返回null）
     */
    fun checkAndHandleDeviceLogin(
        tenantId: Long,
        userId: Long,
        request: HttpServletRequest
    ): UserDeviceResp?

    /**
     * 记录设备活跃
     *
     * @param userId 用户ID
     * @param deviceId 设备ID
     */
    fun recordDeviceActivity(userId: Long, deviceId: String)

    /**
     * 吊销指定设备
     *
     * @param userId 用户ID
     * @param deviceId 设备ID
     * @param reason 吊销原因
     */
    fun revokeDevice(userId: Long, deviceId: String, reason: String)

    /**
     * 吊销用户的所有设备
     *
     * @param userId 用户ID
     * @param reason 吊销原因
     */
    fun revokeAllDevices(userId: Long, reason: String)

    /**
     * 吊销指定类型的所有设备
     *
     * @param userId 用户ID
     * @param deviceType 设备类型
     * @param reason 吊销原因
     */
    fun revokeDevicesByType(userId: Long, deviceType: String, reason: String)

    /**
     * 获取用户的活跃设备列表
     *
     * @param userId 用户ID
     * @return 设备列表
     */
    fun getActiveDevices(userId: Long): List<UserDeviceResp>

    /**
     * 获取用户各类型设备的活跃数量
     *
     * @param userId 用户ID
     * @return 设备类型 -> 数量
     */
    fun getActiveDeviceCountByType(userId: Long): Map<String, Int>

    /**
     * 获取设备策略
     *
     * @param tenantId 租户ID
     * @param deviceType 设备类型
     * @return 设备策略
     */
    fun getDevicePolicy(tenantId: Long, deviceType: String): DevicePolicyResp

    /**
     * 清理空闲超时的设备（保留天数取部署默认配置）
     */
    fun cleanupIdleDevices()

    /**
     * 清理空闲超时的设备（跨租户平台维护操作）：
     * last_active_at 早于 now - retentionDays 且未吊销的设备行批量置 revoked。
     *
     * @param retentionDays 空闲保留天数（任务中心 param 可覆盖）
     * @return 本轮吊销行数
     */
    fun cleanupIdleDevices(retentionDays: Long): Int
}
