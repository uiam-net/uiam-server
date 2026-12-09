package net.uiam.authn.service.impl

import net.uiam.authn.domain.resp.DevicePolicyResp
import net.uiam.authn.domain.resp.UserDeviceResp
import net.uiam.authn.service.IDeviceManagementService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import org.jooq.DSLContext
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.SecurityUserDevices
import jakarta.servlet.http.HttpServletRequest
import java.time.LocalDateTime

/**
 * 设备管理服务实现（临时存根实现；空闲清理已真实落地）
 *
 * TODO: 完整实现需要集成设备指纹、会话管理、设备策略等功能
 *
 * @author UIAM Team
 */
@Service
class DeviceManagementServiceImpl(
    private val dsl: DSLContext,
    @Value("\${uiam.security.device.cleanup-retention-days:180}")
    private val defaultCleanupRetentionDays: Long = 180,
) : IDeviceManagementService {

    override fun checkAndHandleDeviceLogin(
        tenantId: Long,
        userId: Long,
        request: HttpServletRequest
    ): UserDeviceResp? {
        // 临时返回 null，表示不允许登录
        // 实际实现需要：
        // 1. 提取设备指纹（User-Agent、IP、设备ID等）
        // 2. 查询设备策略
        // 3. 检查设备数量限制
        // 4. 记录设备登录
        return null
    }

    override fun recordDeviceActivity(userId: Long, deviceId: String) {
        // 临时空实现
        // 实际实现需要更新设备最后活跃时间
    }

    override fun revokeDevice(userId: Long, deviceId: String, reason: String) {
        // 未实现能力走统一业务错误出口（501 not_implemented），不再抛 NotImplementedError——
        // Error 绕过统一出口的 Exception 兜底，会落成容器错误页而非 problem+json
        // 实际实现需要：
        // 1. 标记设备为已吊销
        // 2. 清除该设备的所有会话
        // 3. 记录吊销原因
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "设备吊销需要集成会话管理")
    }

    override fun revokeAllDevices(userId: Long, reason: String) {
        // 实际实现需要吊销用户的所有设备
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "批量设备吊销需要集成会话管理")
    }

    override fun revokeDevicesByType(userId: Long, deviceType: String, reason: String) {
        // 实际实现需要吊销指定类型的所有设备
        throwError(ErrorCodeEnum.NOT_IMPLEMENTED, "按类型吊销设备需要集成会话管理")
    }

    override fun getActiveDevices(userId: Long): List<UserDeviceResp> {
        // 临时返回空列表
        return emptyList()
    }

    override fun getActiveDeviceCountByType(userId: Long): Map<String, Int> {
        // 临时返回空 Map
        return emptyMap()
    }

    override fun getDevicePolicy(tenantId: Long, deviceType: String): DevicePolicyResp {
        // 临时返回默认策略
        val now = java.time.OffsetDateTime.now()
        return DevicePolicyResp(
            id = "default-policy",
            deviceType = deviceType,
            deviceTypeName = getDeviceTypeName(deviceType),
            maxConcurrent = 5,
            maxTotal = 10,
            kickStrategy = DevicePolicyResp.KICK_STRATEGY_OLDEST,
            kickStrategyName = "踢出最旧设备",
            idleTimeoutMinutes = 30,
            isEnabled = true,
            createdAt = now,
            updatedAt = now
        )
    }

    private fun getDeviceTypeName(deviceType: String): String {
        return when (deviceType) {
            DevicePolicyResp.DEVICE_TYPE_IOS -> "iOS"
            DevicePolicyResp.DEVICE_TYPE_ANDROID -> "Android"
            DevicePolicyResp.DEVICE_TYPE_WEB -> "Web浏览器"
            DevicePolicyResp.DEVICE_TYPE_DESKTOP -> "桌面应用"
            else -> "未知设备"
        }
    }

    override fun cleanupIdleDevices() {
        cleanupIdleDevices(defaultCleanupRetentionDays)
    }

    /**
     * 空闲设备清理（跨租户平台维护操作，runWithoutTenantFilter 显式豁免租户谓词检测）：
     * last_active_at 早于 now - retentionDays 且未吊销的行批量置 revoked。
     * 定时入口在任务中心（deviceSessionCleanupJobHandler，每日 03:20，param 可覆盖天数）。
     */
    @Transactional(rollbackFor = [Exception::class])
    override fun cleanupIdleDevices(retentionDays: Long): Int {
        val t = SecurityUserDevices.SECURITY_USER_DEVICES
        val now = LocalDateTime.now()
        return runWithoutTenantFilter {
            dsl.update(t)
                .set(t.IS_REVOKED, true)
                .set(t.REVOKED_AT, now)
                .set(t.REVOKED_REASON, "idle-cleanup: 超过 ${retentionDays} 天未活跃")
                .where(t.IS_REVOKED.eq(false).and(t.LAST_ACTIVE_AT.lt(now.minusDays(retentionDays))))
                .execute()
        }
    }
}
