package net.uiam.core.job

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.identity.IMembershipInternalService
import tech.zhenbei.unilibs.job.core.handler.JobHandler
import java.time.OffsetDateTime

/**
 * 租户过期自动切断任务（原 boot 模块 TenantExpirationJob 迁任务中心；
 * integration-scenarios 062，逻辑不变）：
 * expire_time 不是存储状态（EXPIRED 不可手动设置），本任务每小时扫描
 * "expire_time 已过、status 仍启用"的租户，复用 updateTenantStatus 执行与手动停用
 * 同款状态转换——TenantStatusChangedEvent 触发缓存失效，四条通道（存量 JWT /
 * password grant / client_credentials / refresh）在 SLA（≤60s）内全部断流。
 * 系统租户不设置 expire_time，天然不会被扫出。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("tenantExpirationJobHandler")
class TenantExpirationJobHandler(
    private val tenantRepository: TenantRepository,
    private val tenantService: ITenantService
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        logger.info("[TenantExpiration] 开始检查到期租户...")

        val expiredIds = try {
            tenantRepository.findExpiredActiveTenantIds(OffsetDateTime.now())
        } catch (e: Exception) {
            logger.error("[TenantExpiration] 查询到期租户失败", e)
            return "error=scan-failed"
        }

        if (expiredIds.isEmpty()) {
            logger.info("[TenantExpiration] 无到期租户")
            return "suspended=0"
        }

        logger.info("[TenantExpiration] 发现 {} 个到期租户，执行自动停用: {}", expiredIds.size, expiredIds)

        var suspended = 0
        for (tenantId in expiredIds) {
            try {
                tenantService.updateTenantStatus(tenantId, 0)
                suspended++
            } catch (e: Exception) {
                logger.error("[TenantExpiration] 租户 {} 自动停用失败", tenantId, e)
            }
        }

        logger.info("[TenantExpiration] 自动停用完成: {}/{}", suspended, expiredIds.size)
        return "suspended=$suspended/${expiredIds.size}"
    }
}

/**
 * 外包人员合同到期自动禁用任务（原 boot 模块 ExternalMemberExpirationJob 迁任务中心，逻辑不变）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("externalMemberExpirationJobHandler")
class ExternalMemberExpirationJobHandler(
    private val membershipInternalService: IMembershipInternalService
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        logger.info("[ExternalMemberExpiration] 开始检查到期外包人员...")
        val disabledIds = membershipInternalService.disableExpiredExternalMembers()
        if (disabledIds.isNotEmpty()) {
            logger.info("[ExternalMemberExpiration] 已禁用 {} 个到期外包人员: {}", disabledIds.size, disabledIds)
        } else {
            logger.info("[ExternalMemberExpiration] 无到期外包人员")
        }
        return "disabled=${disabledIds.size}"
    }
}
