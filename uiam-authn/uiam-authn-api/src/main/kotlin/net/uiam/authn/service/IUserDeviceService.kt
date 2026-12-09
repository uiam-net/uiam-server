package net.uiam.authn.service

import net.uiam.authn.domain.req.DeviceRegisterReq
import net.uiam.authn.domain.resp.DevicePolicyCheckResp
import net.uiam.authn.domain.resp.DeviceResp
import net.uiam.authn.domain.resp.UserDeviceResp

/**
 * 用户设备服务接口
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
interface IUserDeviceService {

    /**
     * 注册设备（用户登录时调用）
     *
     * @param userId 用户ID
     * @param request 设备注册请求
     * @return 注册的设备
     */
    fun registerDevice(userId: Long, request: DeviceRegisterReq): UserDeviceResp

    /**
     * 检查设备策略（登录前调用）
     *
     * @param userId 用户ID
     * @param deviceType 设备类型
     * @return 策略检查结果
     */
    fun checkDevicePolicy(userId: Long, deviceType: String): DevicePolicyCheckResp

    /**
     * 获取用户的所有设备
     *
     * @param userId 用户ID
     * @return 设备列表
     */
    fun getUserDevices(userId: Long): List<DeviceResp>

    /**
     * 根据ID获取设备
     *
     * @param deviceId 设备ID
     * @return 设备信息
     */
    fun getDeviceById(deviceId: String): UserDeviceResp?

    /**
     * 根据设备唯一标识获取设备
     *
     * @param userId 用户ID
     * @param deviceId 设备唯一标识
     * @return 设备信息
     */
    fun getDeviceByUserIdAndDeviceId(userId: Long, deviceId: String): UserDeviceResp?

    /**
     * 吊销设备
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
     * 信任设备（跳过 MFA）
     *
     * @param userId 用户ID
     * @param deviceId 设备ID
     */
    fun trustDevice(userId: Long, deviceId: String)

    /**
     * 取消信任设备
     *
     * @param userId 用户ID
     * @param deviceId 设备ID
     */
    fun untrustDevice(userId: Long, deviceId: String)

    /**
     * 检查设备是否已信任
     *
     * @param userId 用户ID
     * @param deviceFingerprint 设备指纹
     * @return 是否已信任
     */
    fun isDeviceTrusted(userId: Long, deviceFingerprint: String): Boolean

    /**
     * 更新设备最后活跃时间
     *
     * @param deviceId 设备ID
     */
    fun updateLastActiveTime(deviceId: String)

    /**
     * 清理过期设备（超过 N 天未活跃）
     *
     * @param idleDays 空闲天数
     * @return 清理的设备数量
     */
    fun cleanIdleDevices(idleDays: Int): Int

    /**
     * 获取用户的活动设备数量
     *
     * @param userId 用户ID
     * @return 活动设备数量
     */
    fun getActiveDeviceCount(userId: Long): Int

    /**
     * 获取用户指定类型的活动设备数量
     *
     * @param userId 用户ID
     * @param deviceType 设备类型
     * @return 活动设备数量
     */
    fun getActiveDeviceCountByType(userId: Long, deviceType: String): Int

}
