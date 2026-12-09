package net.uiam.authn.service

/**
 * OAuth2 Token 查询服务接口
 *
 * 提供跨模块的 Token 查询功能，避免循环依赖
 *
 * @author UIAM Team
 * @since 2026-03-28
 */
interface IOAuth2TokenService {

    /**
     * 查询指定客户端的所有有效 Token
     *
     * @param clientId 客户端ID
     * @return Token列表（包含用户名、授权类型、签发时间、过期时间等）
     */
    fun listActiveTokensByClient(clientId: String): List<Map<String, Any>>
}
