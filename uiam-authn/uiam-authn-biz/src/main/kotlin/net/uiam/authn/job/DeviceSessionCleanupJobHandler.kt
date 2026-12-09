package net.uiam.authn.job

import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import net.uiam.authn.service.IDeviceManagementService
import tech.zhenbei.unilibs.job.core.handler.JobHandler

/**
 * 空闲设备会话清理任务（DeviceManagementServiceImpl.cleanupIdleDevices 真实实现的首个消费方）：
 * last_active_at 超过保留天数且未吊销的设备行批量置 revoked（跨租户平台维护操作）。
 *
 * param 可覆盖保留天数（手动触发定向清理用；解析失败回默认值）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("deviceSessionCleanupJobHandler")
class DeviceSessionCleanupJobHandler(
    private val deviceManagementService: IDeviceManagementService,
    @Value("\${uiam.security.device.cleanup-retention-days:180}")
    private val defaultRetentionDays: Long = 180,
) : JobHandler {

    override fun execute(param: String?): String? {
        val retentionDays = param?.trim()?.toLongOrNull() ?: defaultRetentionDays
        val revoked = deviceManagementService.cleanupIdleDevices(retentionDays)
        return "revoked=$revoked retention=${retentionDays}d"
    }
}
