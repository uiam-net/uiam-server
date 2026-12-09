package net.uiam.authn.service

import net.uiam.authn.domain.resp.TokenExchangeResp
import org.springframework.security.oauth2.jwt.Jwt

/**
 * Token Exchange 服务接口
 *
 * 实现 RFC 8693 OAuth 2.0 Token Exchange
 *
 * 核心功能：
 * - 应用级 Token（Client Credentials）
 * - 用户级 Token（Token Exchange）
 * - 权限继承（Application ∩ User）
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ITokenExchangeService {

    /**
     * 执行 Token 交换
     *
     * 支持两种模式：
     * 1. 模拟（Impersonation）：服务完全代表用户操作
     * 2. 委托（Delegation）：服务代表用户，但保留服务身份
     *
     * @param subjectJwt 原始用户 Token
     * @param actorJwt 服务 Token（可选）
     * @param clientId 客户端 ID
     * @param requestedTokenType 请求的 Token 类型
     * @param scope 请求的 scope
     * @param tenantId 租户 ID
     * @return TokenExchangeResp RFC 8693 标准响应
     */
    fun exchangeToken(
        subjectJwt: Jwt,
        actorJwt: Jwt?,
        clientId: String?,
        requestedTokenType: String?,
        scope: String?,
        tenantId: Long,
        targetAgentUuid: String? = null
    ): TokenExchangeResp

    /**
     * 验证客户端是否允许使用指定的 grant_type
     */
    fun isGrantTypeAllowed(clientId: String, grantType: String): Boolean

    /**
     * 验证客户端是否允许访问指定的 scope
     */
    fun isScopeAllowed(clientId: String, scope: String): Boolean

    /**
     * 获取应用的权限配置
     */
    fun getApplicationPermissions(clientId: String): Set<String>

    /**
     * 计算最终权限（应用权限 ∩ 用户权限）
     */
    fun intersectPermissions(
        applicationPermissions: Set<String>,
        userPermissions: Set<String>
    ): Set<String>
}
