package net.uiam.authz.service

import net.uiam.authz.domain.req.BindAuthzModelReq
import net.uiam.authz.domain.resp.AuthzModelBindingPreviewResp
import net.uiam.authz.domain.resp.AuthzModelBindingResp

/**
 * 空间授权模型绑定服务（多模型权限系统）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface IAuthzModelBindingService {

    /**
     * 查询空间当前生效模型
     */
    fun get(spaceUuid: String): AuthzModelBindingResp

    /**
     * 绑定空间模型（覆盖式；变更后级联失效解析缓存）
     */
    fun bind(spaceUuid: String, req: BindAuthzModelReq): AuthzModelBindingResp

    /**
     * 模型切换预检（dry-run，不落库）：给出目标模型的就绪度提示（策略/条目存量、
     * 切换后语义变化），供管理界面在确认弹层展示
     */
    fun preview(spaceUuid: String, req: BindAuthzModelReq): AuthzModelBindingPreviewResp
}
