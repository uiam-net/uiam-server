package net.uiam.server.job.reconcile

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty
import org.springframework.context.ApplicationContext
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import net.uiam.job.job.JobSeedContributor
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobTriggerRequestRepository
import tech.zhenbei.unilibs.job.core.SchedulerManager

/**
 * 任务中心引导件装配（seeder + reconciler）。
 *
 * 装配门用**属性门 + 构造注入 fail-fast**（历史教训：@ConditionalOnBean 在
 * 用户配置类上恒假——SchedulerManager 由 starter AutoConfiguration 迟于扫描期注册，
 * 条件会静默翻 false；属性开了而 Quartz 底座缺席即启动期报错，不容静默降级）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "uiam.job.reconcile", name = ["enabled"], havingValue = "true", matchIfMissing = true)
class JobReconcileConfiguration {

    @Bean
    fun jobSeeder(
        contributors: List<JobSeedContributor>,
        definitionRepository: JobDefinitionRepository,
    ): JobSeeder = JobSeeder(contributors, definitionRepository)

    @Bean
    fun jobDefinitionReconciler(
        schedulerManager: SchedulerManager,
        scheduler: org.quartz.Scheduler,
        definitionRepository: JobDefinitionRepository,
        triggerRequestRepository: JobTriggerRequestRepository,
        applicationContext: ApplicationContext,
    ): JobDefinitionReconciler = JobDefinitionReconciler(
        scheduler = scheduler,
        schedulerManager = schedulerManager,
        definitionRepository = definitionRepository,
        triggerRequestRepository = triggerRequestRepository,
        applicationContext = applicationContext,
    )
}
