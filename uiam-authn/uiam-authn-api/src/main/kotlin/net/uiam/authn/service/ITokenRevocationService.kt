package net.uiam.authn.service

import net.uiam.authn.domain.resp.TokenRevocationResp

/**
 * Token 撤销服务接口
 *
 * 提供 Token 撤销功能，支持：
 * - 撤销 Access Token
 * - 撤销 Refresh Token
 * - 清除用户所有活跃 Token（强制登出）
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ITokenRevocationService {

    /**
     * 撤销 Token 并登出用户
     *
     * @param token Bearer Token（不含 "Bearer " 前缀）
     * @return 撤销结果
     */
    fun revokeToken(token: String): TokenRevocationResp

    /**
     * 强制登出用户（撤销该用户的所有 Token）
     *
     * @param userId 用户 ID
     * @return 撤销结果
     */
    fun revokeAllUserTokens(userId: Long): TokenRevocationResp

    /**
     * 通过 Token JTI 撤销 Token
     *
     * @param userId 用户 ID
     * @param tokenJti Token 的 JWT ID
     * @return 撤销结果
     */
    fun revokeTokenByJti(userId: Long, tokenJti: String): TokenRevocationResp

    /**
     * 因密码修改撤销用户所有 Token
     *
     * @param userId 用户 ID
     * @return 撤销结果
     */
    fun revokeTokensOnPasswordChange(userId: Long): TokenRevocationResp
}
