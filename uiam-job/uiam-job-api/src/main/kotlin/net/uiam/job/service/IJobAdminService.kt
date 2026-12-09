package net.uiam.job.service

import net.uiam.job.domain.req.JobDefinitionCreateReq
import net.uiam.job.domain.req.JobDefinitionUpdateReq
import net.uiam.job.domain.resp.JobDefinitionResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 任务定义管理服务（console 面：创建/更新/启停/查询）。
 *
 * @author UIAM Team
 * @since 2026-10-17
 */
interface IJobAdminService {

    /** 分页列表（q/filter/sort 五参数标准；含 next_fire_at / handler_missing / 最近执行摘要投影） */
    fun pageByFilter(filter: String?, q: String?, sort: String?, pageNum: Long, pageSize: Long): PageResult<JobDefinitionResp>

    /** 详情（不存在 → 404 JOB_NOT_FOUND） */
    fun get(uuid: String): JobDefinitionResp

    /** 创建（kind↔cron/interval 恒等校验 + cron 归一粗检 + uk 预检；创建即 enabled=true） */
    fun create(req: JobDefinitionCreateReq, operator: String): JobDefinitionResp

    /**
     * 更新（PATCH 语义：null = 不改；handler_name/kind/trigger_policy 身份字段不可改）。
     * cron/param/启停变更由 reconciler 秒级收敛进 Quartz。
     */
    fun update(uuid: String, req: JobDefinitionUpdateReq, operator: String): JobDefinitionResp
}
