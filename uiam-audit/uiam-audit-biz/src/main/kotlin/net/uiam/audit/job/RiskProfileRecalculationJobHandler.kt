package net.uiam.audit.job

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Component
import net.uiam.audit.repository.RiskProfileRepository
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.audit.service.impl.ToxicPermissionCombinationService
import tech.zhenbei.unilibs.job.core.handler.JobHandler

/**
 * 成员风险画像定期重算任务（原 boot 模块 RiskProfileRecalculationJob 迁任务中心；
 * employee-risk-profiling P16.1，逻辑不变）：
 * 事件驱动评分链路的盲区是 ROLE 主体的权限变更（影响全部持有者但不产生逐成员事件），
 * 本任务每日游标全量重算，把"信号新鲜度收敛"从展示层兜底为持久化层兜底。
 *
 * 幂等 upsert 语义保留：评分与标签重复执行只多耗一次读，不产生重复告警。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Component("riskProfileRecalculationJobHandler")
class RiskProfileRecalculationJobHandler(
    private val riskProfileRepository: RiskProfileRepository,
    private val toxicPermissionCombinationService: ToxicPermissionCombinationService,
    private val riskProfileService: RiskProfileService,
    @Value("\${uiam.security.risk-profiling.enabled:true}")
    private val enabled: Boolean = true,
) : JobHandler {

    private val logger = LoggerFactory.getLogger(javaClass)

    override fun execute(param: String?): String? {
        if (!enabled) {
            return "skipped=risk-profiling-disabled"
        }
        logger.info("[RiskProfileRecalculation] 开始全量重算成员风险画像...")

        var cursor = 0L
        var processed = 0
        var failed = 0
        try {
            while (true) {
                val batch = riskProfileRepository.listBatch(cursor, BATCH_SIZE)
                if (batch.isEmpty()) {
                    break
                }
                for (profile in batch) {
                    try {
                        toxicPermissionCombinationService.evaluateMembership(
                            tenantId = profile.tenantId,
                            membershipId = profile.membershipId,
                            username = profile.username
                        )
                        riskProfileService.refreshDepartureWeight(profile.tenantId, profile.membershipId)
                        processed++
                    } catch (e: Exception) {
                        failed++
                        logger.warn(
                            "[RiskProfileRecalculation] 画像重算失败 profileId={} member={} err={}",
                            profile.id, profile.membershipId, e.message
                        )
                    }
                    profile.id?.let { cursor = it }
                }
            }
        } catch (e: Exception) {
            logger.error("[RiskProfileRecalculation] 扫描画像批次失败，本轮终止 cursor={}", cursor, e)
        }

        logger.info("[RiskProfileRecalculation] 全量重算完成: 成功 {}，失败 {}", processed, failed)
        return "processed=$processed failed=$failed"
    }

    companion object {
        /** 单批扫描行数（游标翻批，内存有界） */
        const val BATCH_SIZE = 200
    }
}
