package net.uiam.authn.service

/**
 * 用户会话服务接口
 *
 * 从 JWT Token 中解析用户信息
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface IUserSessionService {

    /**
     * 根据 Token 获取用户信息
     *
     * @param token JWT Access Token
     * @return 用户信息（Map 格式），如果 Token 无效则返回 null
     */
    fun getUserByToken(token: String): Map<String, Any>?
}
