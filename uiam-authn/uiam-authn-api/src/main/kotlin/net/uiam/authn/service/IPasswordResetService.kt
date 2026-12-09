package net.uiam.authn.service

import net.uiam.authn.domain.req.PasswordResetConfirmReq
import net.uiam.authn.domain.req.PasswordResetReq
import net.uiam.authn.domain.resp.PasswordResetResp

/**
 * 密码重置服务接口
 *
 * 处理用户密码重置逻辑
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface IPasswordResetService {

    /**
     * 请求密码重置
     *
     * @param request 密码重置请求
     * @return 密码重置响应
     */
    fun requestReset(request: PasswordResetReq): PasswordResetResp

    /**
     * 确认密码重置
     *
     * @param request 密码重置确认请求
     * @return 密码重置响应
     */
    fun confirmReset(request: PasswordResetConfirmReq): PasswordResetResp
}
