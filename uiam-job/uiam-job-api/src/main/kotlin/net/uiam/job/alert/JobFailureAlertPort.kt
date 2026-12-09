package net.uiam.job.alert

/**
 * 任务失败告警载荷。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
data class JobFailureAlert(
    /** 关联任务实例 uuid（裸调度执行无实例时为 null） */
    val instanceUuid: String?,
    /** 实例种类（裸执行为 null） */
    val kind: String?,
    /** 执行器 bean 名（裸执行恒有；去抖键回落优先级：handlerName > kind） */
    val handlerName: String?,
    /** 租户 ID（平台级任务为 null） */
    val tenantId: Long?,
    /** 原始失败信息（异常摘要） */
    val message: String,
)

/**
 * 任务失败告警出口：实现方自行承担配置门、去抖与投递异常吞并
 * （告警是旁路，不得打断执行日志/实例终态写路径）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface JobFailureAlertPort {

    /** 失败终态已落库后调用；实现必须自吞异常 */
    fun onJobFailed(alert: JobFailureAlert)
}
