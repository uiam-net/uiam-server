package net.uiam.job.service

import net.uiam.job.domain.req.JobTriggerReq
import net.uiam.job.domain.resp.JobDispatchResp
import net.uiam.job.domain.resp.JobTriggerResp

/**
 * 手动触发服务：只落 pending 的 job_trigger_requests 行，实际触发由
 * reconciler 秒级消费（D8：管理指令走 DB 期望状态，无服务间 HTTP）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface IJobTriggerService {

    /**
     * 通用面（console 按钮）：按定义 uuid 提交手动触发。
     * 停用定义 → 409；uiam 平台任务无跨租户风险，允许 param_override（与基线的差异）。
     */
    fun submit(definitionUuid: String, req: JobTriggerReq?, operator: String): JobTriggerResp

    /**
     * 域薄端点受信通道：按 handlerName 提交（handler_name 是定义 uk）。
     * 解析不到定义 → 404。
     */
    fun submitByHandlerName(handlerName: String, req: JobTriggerReq?, operator: String): JobDispatchResp
}
