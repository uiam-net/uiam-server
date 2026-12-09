package net.uiam.protocol.storage

import net.uiam.protocol.config.IProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.model.TokenInfo
import java.time.LocalDateTime

/**
 * 协议存储接口
 *
 * 定义协议相关数据的存储操作
 *
 * @author UIAM Team
 */
interface IProtocolStorage {

    /**
     * 存储访问令牌
     */
    fun storeAccessToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime, scope: String? = null): Boolean

    /**
     * 存储刷新令牌
     */
    fun storeRefreshToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime, scope: String? = null): Boolean

    /**
     * 存储 ID Token
     */
    fun storeIdToken(token: String, userId: Long, username: String, expiresAt: LocalDateTime): Boolean

    /**
     * 获取访问令牌信息
     */
    fun getAccessTokenInfo(token: String): TokenInfo?

    /**
     * 获取刷新令牌信息
     */
    fun getRefreshTokenInfo(token: String): TokenInfo?

    /**
     * 获取 ID Token 信息
     */
    fun getIdTokenInfo(token: String): TokenInfo?

    /**
     * 删除访问令牌
     */
    fun deleteAccessToken(token: String): Boolean

    /**
     * 删除刷新令牌
     */
    fun deleteRefreshToken(token: String): Boolean

    /**
     * 删除 ID Token
     */
    fun deleteIdToken(token: String): Boolean

    /**
     * 检查令牌是否存在
     */
    fun existsToken(token: String): Boolean

    /**
     * 清理过期令牌
     */
    fun cleanupExpiredTokens(): Int

    /**
     * 存储协议配置
     */
    fun storeProtocolConfig(config: IProtocolConfig): Boolean

    /**
     * 获取协议配置
     */
    fun getProtocolConfig(protocolType: ProtocolTypeEnum): IProtocolConfig?

    /**
     * 更新协议配置
     */
    fun updateProtocolConfig(config: IProtocolConfig): Boolean

    /**
     * 删除协议配置
     */
    fun deleteProtocolConfig(protocolType: ProtocolTypeEnum): Boolean

    /**
     * 存储通用键值（带 TTL；用于 launch state 留痕/防重放等协议过渡数据，P2 SAML 复用）。
     * 不改变既有令牌/协议配置存取语义，仅扩展最小 KV 能力（app-protocol-adapter Task 5）。
     *
     * @param ttlSeconds 过期秒数（<=0 视为立即过期）
     */
    fun storeKeyValue(key: String, value: String, ttlSeconds: Long): Boolean

    /**
     * 读取通用键值；不存在或已过期返回 null（过期即清，与令牌读取语义一致）。
     */
    fun getKeyValue(key: String): String?

    /**
     * 删除通用键值；返回是否确有删除。
     */
    fun deleteKeyValue(key: String): Boolean

    /**
     * 初始化存储
     */
    fun initialize()

    /**
     * 销毁存储
     */
    fun destroy()
}
