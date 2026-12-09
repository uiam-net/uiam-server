package net.uiam.authn.service

import net.uiam.authn.domain.resp.CaptchaResp

/**
 * 验证码服务接口
 *
 * 提供图形验证码的生成、验证和刷新功能
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ICaptchaService {

    /**
     * 生成验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @return 验证码数据（图片 Base64 和验证码 ID）
     */
    fun generateCaptcha(sessionId: String): CaptchaResp

    /**
     * 验证验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @param userInput 用户输入的验证码
     * @return 是否验证成功
     */
    fun verifyCaptcha(sessionId: String, userInput: String): Boolean

    /**
     * 刷新验证码
     *
     * @param sessionId 会话 ID 或客户端标识
     * @return 新的验证码数据
     */
    fun refreshCaptcha(sessionId: String): CaptchaResp

    /**
     * 检查是否需要显示验证码
     *
     * @param identifier 用户标识（用户名或 IP）
     * @return 是否需要验证码
     */
    fun needsCaptcha(identifier: String): Boolean
}
