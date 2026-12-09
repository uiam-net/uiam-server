package net.uiam.job.service.impl

import org.springframework.stereotype.Service
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.job.domain.req.JobTriggerReq
import net.uiam.job.domain.resp.JobDispatchResp
import net.uiam.job.domain.resp.JobTriggerResp
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobTriggerRequestRepository
import net.uiam.job.service.IJobTriggerService
import java.time.LocalDateTime

/**
 * 手动触发服务：只落 pending 请求行，实际触发由 reconciler 秒级消费
 * （D8：管理指令走 DB 期望状态通道，无服务间 HTTP）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
@Service
open class DefaultJobTriggerService(
    private val definitionRepository: JobDefinitionRepository,
    private val triggerRequestRepository: JobTriggerRequestRepository,
) : IJobTriggerService {

    override fun submit(definitionUuid: String, req: JobTriggerReq?, operator: String): JobTriggerResp {
        val row = definitionRepository.findByUuid(definitionUuid)
            ?: throwError(ErrorCodeEnum.JOB_NOT_FOUND, "任务定义不存在: %s", definitionUuid)
        return JobTriggerResp(accept(row, req, operator).uuid)
    }

    override fun submitByHandlerName(handlerName: String, req: JobTriggerReq?, operator: String): JobDispatchResp {
        val row = definitionRepository.findByHandlerName(handlerName)
            ?: throwError(ErrorCodeEnum.JOB_NOT_FOUND, "任务定义不存在: %s", handlerName)
        return JobDispatchResp(accept(row, req, operator).uuid, null)
    }

    /**
     * 受理共通段：停用拒绝（先校验再落行）；落 pending 行。
     * param_override 允许（与基线的差异：uiam 任务全平台级、无跨租户定向执行风险，
     * device 清理等场景需要传参）；空白串视同无覆盖。
     */
    private fun accept(
        row: JobDefinitionRepository.JobDefinitionRow,
        req: JobTriggerReq?,
        operator: String,
    ) = if (!row.enabled) {
        throwError(ErrorCodeEnum.JOB_DISABLED, "任务已停用，无法手动触发: %s", row.handlerName)
    } else {
        triggerRequestRepository.insert(
            handlerName = row.handlerName,
            paramOverride = req?.param_override?.takeIf { it.isNotBlank() },
            requestedBy = operator,
            requestedAt = LocalDateTime.now(),
        )
    }
}
