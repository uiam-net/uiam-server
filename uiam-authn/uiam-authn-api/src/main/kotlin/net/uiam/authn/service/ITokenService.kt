package net.uiam.authn.service

import net.uiam.authn.domain.resp.AuthTokenResp



/**
 * Token 服务接口
 *
 * 用于生成和管理 OAuth2/OIDC Token
 *
 * @author UIAM Team
 */
interface ITokenService {

    /**
     * 为用户生成 Token
     *
     * v3.0 架构升级：
     * - tenantCode/tenantId/tenantName 不再放入 JWT Token
     * - JWT Token 只包含身份信息（user_id）
     * - 租户和空间上下文通过 HTTP Header 传递
     * - 租户参数用于 Redis 活跃 Token 管理和返回给前端
     *
     * @param userId 用户ID
     * @param username 用户名
     * @param tenantCode 租户代码（可选，用于 Redis 单设备登录管理）
     * @param tenantId 租户ID（可选，用于返回给前端存储）
     * @param tenantName 租户名称（可选，用于返回给前端显示）
     * @param clientId 客户端ID（可选，默认使用社交登录客户端）
     * @param scopes 授权范围（可选）
     * @param extraClaims 附加 JWT claims（可选；key 即 claim 名，如社交登录的 openid/unionid/identity_uuid）
     * @return Token 响应
     */
    fun generateToken(
        userId: Long,
        username: String,
        tenantCode: String? = null,
        tenantId: Long? = null,
        tenantName: String? = null,
        clientId: String? = null,
        scopes: Set<String>? = null,
        extraClaims: Map<String, String>? = null
    ): AuthTokenResp

    /**
     * 刷新 Token
     *
     * 使用 refresh_token 获取新的 access_token 和 refresh_token
     *
     * @param refreshToken 刷新令牌
     * @return 新的 Token 响应
     * @throws net.uiam.core.exception.UiamException 如果 refresh token 无效或过期
     */
    fun refreshToken(refreshToken: String): AuthTokenResp
}
