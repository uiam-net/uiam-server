package net.uiam.authz.service

import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationRequest

/**
 * 授权判定服务（多模型权限系统唯一判定入口）
 *
 * 按 `request.spaceId` 解析该 space 绑定的授权模型，路由到对应
 * `AuthorizationModel` 实现。业务代码/切面只依赖本接口，不感知具体模型。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
interface IPolicyDecisionService {

    /**
     * 对单个授权请求做判定
     *
     * 永不抛业务异常：模型未注册等内部异常一律 fail-closed 返回 DENY。
     */
    fun decide(request: AuthorizationRequest): AuthorizationDecision
}
