package net.uiam.job.job

/**
 * 任务种子贡献者：各业务域做成 Spring bean，声明本域的任务定义种子。
 *
 * 收集方（JobSeeder）按 handlerName 全局查重，重复声明 fail-fast
 * （种子冲突是代码错误，启动期暴露优于静默吞并）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface JobSeedContributor {

    /** 本域的任务定义种子（同域内 handlerName 不得重复） */
    fun seeds(): List<JobDefinitionSeed>
}
