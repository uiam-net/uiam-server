package net.uiam.job.service

import net.uiam.job.domain.req.InstanceExecutionUpdate
import net.uiam.job.domain.req.JobInstanceCreateReq
import net.uiam.job.domain.resp.JobInstanceResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 任务实例服务（中心工单统一家：创建/进度回写/认领/查询/生命周期路由）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface IJobInstanceService {

    /** 创建实例（status 落 pending；kind+idem_key 撞唯一键 → 409） */
    fun create(req: JobInstanceCreateReq, operator: String): JobInstanceResp

    /**
     * 执行进度回写（PATCH 语义）：running 惰性盖 begin_at、终态盖 end_at；
     * failed 转移触发失败告警（去抖旁路）；终态行再改 status → 400。
     */
    fun updateExecution(instanceUuid: String, update: InstanceExecutionUpdate)

    /** 分页列表（q/filter/sort 五参数标准；租户选择器刻意不在白名单——雪花租户键永不对外） */
    fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobInstanceResp>

    /**
     * FIFO 探测 + CAS 认领 pending→running（begin_at=now），多进程互斥；
     * kinds 空 → 400。域工作线程消费队列的标准入口。
     */
    fun claimPending(kinds: Collection<String>): JobInstanceResp?

    /** 详情（不存在 → 404） */
    fun get(uuid: String): JobInstanceResp

    /** 取消实例（按 kind 路由 JobInstanceLifecyclePort；无适配器 → 400） */
    fun cancel(uuid: String, operator: String)

    /** 暂停实例（同上路由） */
    fun pause(uuid: String, operator: String)

    /** 恢复实例（同上路由） */
    fun resume(uuid: String, operator: String)
}
