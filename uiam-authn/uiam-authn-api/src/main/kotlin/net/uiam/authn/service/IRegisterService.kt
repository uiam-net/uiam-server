package net.uiam.authn.service

import net.uiam.authn.domain.req.InvitationRegisterRequest
import net.uiam.authn.domain.req.UserRegisterReq
import net.uiam.authn.domain.resp.RegisterResp

/**
 * 用户注册服务接口
 *
 * 处理用户自注册逻辑
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface IRegisterService {

    /**
     * 处理用户注册
     *
     * @param request 注册请求
     * @return 注册响应
     */
    fun register(request: UserRegisterReq): RegisterResp

    /**
     * 通过邀请码注册
     *
     * 验证邀请码有效性后，根据邀请信息在对应租户和空间中创建成员和凭证。
     *
     * @param code 邀请码
     * @param request 注册请求
     * @return 注册响应
     */
    fun registerWithInvitation(code: String, request: InvitationRegisterRequest): RegisterResp
}
