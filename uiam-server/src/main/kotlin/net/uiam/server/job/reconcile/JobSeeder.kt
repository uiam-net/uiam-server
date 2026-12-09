package net.uiam.server.job.reconcile

import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import net.uiam.job.job.JobDefinitionSeed
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.job.JobSeedContributor
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.support.JobCronValidator

/**
 * 任务种子导入器（boot 尾声）：收集全部 [JobSeedContributor]，insert-if-absent 灌入
 * job_definitions——**绝不 UPDATE（console 手改永远赢，D1）**。
 *
 * 同 handlerName 双域重复声明 → 启动 fail-fast（种子冲突是代码错误）。
 * 跑在 ApplicationRunner，领先 reconciler 首个 @Scheduled tick（initialDelay 5s）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
open class JobSeeder(
    private val contributors: List<JobSeedContributor>,
    private val definitionRepository: JobDefinitionRepository,
) : ApplicationRunner {

    private val logger = LoggerFactory.getLogger(javaClass)

    private val seedsByHandler = collectSeeds(contributors)

    override fun run(args: ApplicationArguments) {
        var inserted = 0
        var skipped = 0
        for (seed in seedsByHandler.values) {
            if (definitionRepository.existsByHandlerName(seed.handlerName)) {
                skipped++
                continue
            }
            definitionRepository.insert(toDraft(seed))
            inserted++
        }
        logger.info(
            "[JobSeeder] contributor={} 个，种子 {} 条：新增 {} / 已存在跳过 {}（种子永不覆盖——console 手改永远赢）",
            contributors.size, seedsByHandler.size, inserted, skipped
        )
    }

    /** handlerName 全局查重 fail-fast */
    private fun collectSeeds(contributors: List<JobSeedContributor>): Map<String, JobDefinitionSeed> {
        val byHandler = LinkedHashMap<String, JobDefinitionSeed>()
        val sourceByHandler = LinkedHashMap<String, String>()
        for (contributor in contributors) {
            val source = contributor.javaClass.simpleName
            for (seed in contributor.seeds()) {
                val previous = sourceByHandler.put(seed.handlerName, source)
                if (previous != null) {
                    throw IllegalStateException(
                        "任务种子 handlerName 重复声明（$previous / $source）: ${seed.handlerName}"
                    )
                }
                byHandler[seed.handlerName] = seed
            }
        }
        return byHandler
    }

    /** cron 归一化入库（非法直接抛——种子是代码常量，错值必须启动期暴露） */
    private fun toDraft(seed: JobDefinitionSeed) = JobDefinitionRepository.JobDefinitionDraft(
        handlerName = seed.handlerName,
        kind = seed.kind.wireValue,
        displayName = seed.displayName,
        description = seed.description,
        cron = if (seed.kind == JobDefinitionKind.CRON) {
            JobCronValidator.normalizeAndValidate(seed.cron ?: seed.handlerName)
        } else {
            null
        },
        intervalMs = seed.intervalMs,
        initialDelayMs = seed.initialDelayMs,
        param = seed.param,
        retryCount = seed.retryCount,
        retryIntervalMs = seed.retryIntervalMs,
        triggerPolicy = seed.triggerPolicy.wireValue,
        enabled = true,
        logPolicy = seed.logPolicy.wireValue,
        bizRef = seed.bizRef,
        domainTag = seed.domainTag,
        createdBy = CREATED_BY_SEED,
    )

    private companion object {
        const val CREATED_BY_SEED = "seed"
    }
}
