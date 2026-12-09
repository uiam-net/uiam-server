package net.uiam.authn.service

import net.uiam.authn.domain.resp.SessionData
import net.uiam.authn.domain.resp.SessionInfo

/**
 * 会话管理服务接口
 *
 * 管理用户的多设备登录会话
 *
 * @author UIAM Team
 * @since 2026-02-24
 */
interface ISessionManagementService {

    /**
     * 创建新会话
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID（token JTI）
     * @param sessionInfo 会话信息
     * @param ttl 过期时间（秒）
     * @param maxSessions 最大会话数
     * @return 是否创建成功
     */
    fun createSession(
        userId: Long,
        sessionId: String,
        sessionInfo: SessionInfo,
        ttl: Long,
        maxSessions: Int
    ): Boolean

    /**
     * 获取用户的所有会话
     *
     * @param userId 用户 ID
     * @return 会话列表
     */
    fun getSessions(userId: Long): List<SessionData>

    /**
     * 获取用户当前会话数
     *
     * @param userId 用户 ID
     * @return 会话数量
     */
    fun getSessionCount(userId: Long): Long

    /**
     * 移除指定会话
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     */
    fun removeSession(userId: Long, sessionId: String)

    /**
     * 移除用户的所有会话
     *
     * @param userId 用户 ID
     * @return 移除的会话数量
     */
    fun removeAllSessions(userId: Long): Long

    /**
     * 检查用户是否有指定会话
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     * @return 是否存在
     */
    fun hasSession(userId: Long, sessionId: String): Boolean

    /**
     * 更新会话信息
     *
     * @param userId 用户 ID
     * @param sessionId 会话 ID
     * @param sessionInfo 新的会话信息
     */
    fun updateSession(userId: Long, sessionId: String, sessionInfo: SessionInfo)

    /**
     * 刷新会话过期时间
     *
     * @param userId 用户 ID
     * @param ttl 过期时间（秒）
     */
    fun refreshSessionExpiration(userId: Long, ttl: Long)
}
