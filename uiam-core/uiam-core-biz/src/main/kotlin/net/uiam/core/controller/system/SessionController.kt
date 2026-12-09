package net.uiam.core.controller.system

import net.uiam.authn.domain.resp.epochMsToUtcOrDefault
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authn.domain.resp.SessionData
import net.uiam.core.controller.BaseController
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import net.uiam.authn.domain.resp.*

/**
 * 系统会话管理 Controller
 *
 * 提供管理员级别的会话管理功能：
 * - 查询所有活跃会话
 * - 会话详情查看
 * - 强制登出
 * - 会话统计
 *
 * 路径前缀：/sysv1/sessions
 *
 * @author UIAM Team
 * @since 2026-03-07
 */
@Tag(name = "🔐 系统会话管理", description = "管理员查询和管理所有用户会话")
@RestController
@RequestMapping("/sysv1/sessions")
class SessionController(
    private val redisTemplate: RedisTemplate<String, String>, private val membershipBaseService: IMembershipBaseService, private val roleCheckService: IRoleCheckService,
    // 007：踢出必须杀 token 本体（jti 拉黑 + 删授权记录），只删会话 hash 对 JWT 无强制力；
    // 接口在 authn-api，实现在 authn-biz 运行期装配；可空以兼容裁剪部署
    private val subjectTokenRevocationService: net.uiam.authn.service.ISubjectTokenRevocationService? = null
) : BaseController() {

    private val logger = LoggerFactory.getLogger(SessionController::class.java)

    companion object {
        private const val SESSION_KEY_PREFIX = "session:user:"
    }

    private fun requireSystemAdmin() {
        if (!roleCheckService.isSystemAdmin()) {
            throw org.springframework.security.access.AccessDeniedException("仅系统管理员可执行此操作")
        }
    }

    /**
     * 查询所有活跃会话（分页）
     *
     * GET /sysv1/sessions?current=1&size=20&userId=&keyword=
     *
     * @param current 当前页码
     * @param size 每页大小
     * @param userId 用户ID（可选）
     * @param keyword 关键字搜索（设备名、IP地址）
     * @return 会话列表（分页）
     */
    @Operation(summary = "查询所有活跃会话", description = "管理员查看系统中所有活跃的用户会话")
    @GetMapping
    fun listSessions(
        @RequestParam(defaultValue = "1") current: Long,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(name = "user_id", required = false) userId: String?,
        @RequestParam(required = false) keyword: String?
    ): PageResult<SystemSessionResp> {
        requireSystemAdmin()
        logger.info("查询系统会话列表: current={}, size={}, userId={}, keyword={}", current, size, userId, keyword)

        // 获取所有会话
        val allSessions = getAllSessions()

        // 过滤
        var filteredSessions = allSessions
        if (!userId.isNullOrBlank()) {
            filteredSessions = filteredSessions.filter { it.userId == userId }
        }
        if (!keyword.isNullOrBlank()) {
            filteredSessions = filteredSessions.filter {
                it.deviceName.contains(keyword, ignoreCase = true) || it.ipAddress?.contains(keyword, ignoreCase = true) == true || it.location?.contains(keyword, ignoreCase = true) == true
            }
        }

        // 分页
        val total = filteredSessions.size.toLong()
        val start = ((current - 1) * size).toInt()
        val end = minOf(start + size.toInt(), filteredSessions.size)
        val pageData = if (start < filteredSessions.size) {
            filteredSessions.subList(start, end)
        } else {
            emptyList()
        }

        // 构建分页结果
        logger.info("查询完成: total={}, current={}, size={}", total, current, pageData.size)
        return PageResult.of(pageData.map { it.toResp() }, total, current, size)
    }

    /**
     * 获取会话详情
     *
     * GET /sysv1/sessions/{userId}/{sessionId}
     *
     * @param userId 用户ID
     * @param sessionId 会话ID
     * @return 会话详情
     */
    @Operation(summary = "获取会话详情", description = "查看指定会话的详细信息")
    @GetMapping("/{userId}/{sessionId}")
    fun getSessionDetail(
        @PathVariable userId: String, @PathVariable sessionId: String
    ): SystemSessionResp {
        requireSystemAdmin()
        val membership = membershipBaseService.getByUuid(userId) ?: throw NoSuchElementException("成员关系不存在: membershipId=$userId")
        val membershipInternalId = membership.internalId ?: throw NoSuchElementException("成员关系内部ID不存在: membershipId=$userId")

        val key = sessionKey(membershipInternalId.toString())
        val sessionInfoJson = redisTemplate.opsForHash<String, String>().get(key, sessionId) ?: throw NoSuchElementException("会话不存在: userId=$userId, sessionId=$sessionId")

        val sessionInfo = JacksonUtils.parseObject(sessionInfoJson, net.uiam.authn.domain.resp.SessionInfo::class.java)!!
        return SystemSessionResp(
            userId = userId,
            sessionId = sessionId,
            deviceType = sessionInfo.deviceType ?: "unknown",
            deviceName = sessionInfo.deviceName ?: "Unknown Device",
            ipAddress = sessionInfo.ipAddress ?: "",
            userAgent = sessionInfo.userAgent,
            createdAt = sessionInfo.createdAt.epochMsToUtcOrDefault(),
            lastActivityAt = sessionInfo.lastActivityAt.epochMsToUtcOrDefault(),
            location = sessionInfo.location
        ).toResp()
    }

    /**
     * 强制登出
     *
     * DELETE /sysv1/sessions/{userId}/{sessionId}
     *
     * @param userId 用户ID
     * @param sessionId 会话ID
     */
    @Operation(summary = "强制登出", description = "强制指定会话登出")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{userId}/{sessionId}")
    @RequiresPermission(value = ["system:session:revoke"])
    fun revokeSession(
        @PathVariable userId: String, @PathVariable sessionId: String
    ) {
        requireSystemAdmin()
        logger.info("强制登出: userId={}, sessionId={}", userId, sessionId)
        val membership = membershipBaseService.getByUuid(userId) ?: throw NoSuchElementException("成员关系不存在: membershipId=$userId")
        val membershipInternalId = membership.internalId ?: throw NoSuchElementException("成员关系内部ID不存在: membershipId=$userId")

        val key = sessionKey(membershipInternalId.toString())
        val deleted = redisTemplate.opsForHash<String, String>().delete(key, sessionId)

        if (deleted == null || deleted == 0L) {
            throw NoSuchElementException("会话不存在: userId=$userId, sessionId=$sessionId")
        }

        logger.info("强制登出成功: userId={}, sessionId={}", userId, sessionId)
    }

    /**
     * 强制用户所有会话登出
     *
     * DELETE /sysv1/sessions/user/{userId}
     *
     * @param userId 用户ID
     */
    @Operation(summary = "强制用户所有会话登出", description = "强制指定用户的所有会话登出")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/user/{userId}")
    @RequiresPermission(value = ["system:session:revoke"])
    fun revokeAllUserSessions(
        @PathVariable userId: String
    ) {
        requireSystemAdmin()
        logger.info("强制用户所有会话登出: userId={}", userId)
        val membership = membershipBaseService.getByUuid(userId) ?: throw NoSuchElementException("成员关系不存在: membershipId=$userId")
        val membershipInternalId = membership.internalId ?: throw NoSuchElementException("成员关系内部ID不存在: membershipId=$userId")

        // 007：先杀 token 本体（jti 黑名单 + 授权记录删除——refresh 链断，存量 JWT 下一次请求即 401）
        val revokedRows = subjectTokenRevocationService?.revokeMembershipTokens(
            tenantId = membership.internalTenantId ?: 0L,
            membershipId = membershipInternalId,
            username = membership.username,
            membershipUuid = membership.id
        ) ?: 0

        // 再清会话 hash（会话列表语义）
        val key = sessionKey(membershipInternalId.toString())
        val size = redisTemplate.opsForHash<String, String>().size(key) ?: 0L
        redisTemplate.delete(key)

        logger.info("强制用户所有会话登出成功: userId={}, removed={}, revokedTokenRows={}", userId, size, revokedRows)
    }

    /**
     * 获取会话统计
     *
     * GET /sysv1/sessions/stats
     *
     * @return 会话统计信息
     */
    @Operation(summary = "获取会话统计", description = "获取系统会话的统计信息")
    @GetMapping("/stats")
    fun getSessionStats(): SessionStatsResp {
        // requireSystemAdmin() // 暂时禁用权限检查，用于监控面板

        val allSessions = getAllSessions()

        // 按设备类型统计
        val byDeviceType = allSessions.groupBy { it.deviceType }.mapValues { it.value.size }

        // 按位置统计
        val byLocation = allSessions.filter { !it.location.isNullOrBlank() }.groupBy { it.location!! }.mapValues { it.value.size }

        // 最近登录（最近24小时）
        val oneDayAgo = System.currentTimeMillis() - 24 * 60 * 60 * 1000
        val recentLogins = allSessions.count { it.createdAt.toInstant().toEpochMilli() >= oneDayAgo }

        return SessionStatsResp(
            totalSessions = allSessions.size, uniqueUsers = allSessions.distinctBy { it.userId }.size, byDeviceType = byDeviceType, byLocation = byLocation, recentLogins = recentLogins
        )
    }

    /**
     * 查询在线用户列表（分页）
     *
     * GET /sysv1/online-users?current=1&size=20&keyword=
     *
     * @param current 当前页码
     * @param size 每页大小
     * @param keyword 关键字搜索（用户名、姓名、IP地址）
     * @return 在线用户列表（分页）
     */
    @Operation(summary = "查询在线用户", description = "查看当前在线的所有用户")
    @GetMapping("/online-users")
    fun listOnlineUsers(
        @RequestParam(defaultValue = "1") current: Long, @RequestParam(defaultValue = "20") size: Long, @RequestParam(required = false) keyword: String?
    ): PageResult<OnlineUserResp> {
        requireSystemAdmin()
        logger.info("查询在线用户列表: current={}, size={}, keyword={}", current, size, keyword)

        // 获取所有会话
        val allSessions = getAllSessions()

        // 构建在线用户列表（每个会话一条记录）
        var onlineUsers = allSessions.map { session ->
            // 查询用户信息（使用 Membership 模型）
            val membership = try {
                membershipBaseService.getByUuid(session.userId)
            } catch (e: Exception) {
                logger.warn("查询成员关系失败: membershipId=${session.userId}", e)
                null
            }

            // 解析浏览器信息
            val browser = net.uiam.authn.util.DeviceUtils.parseBrowser(session.userAgent)

            OnlineUserResp(
                id = "${session.userId}_${session.sessionId}", // 组合ID
                userId = session.userId,
                username = membership?.username ?: session.userId,
                realName = null,
                sessionId = session.sessionId,
                ipAddress = session.ipAddress,
                userAgent = session.userAgent,
                loginTime = session.createdAt,
                lastActivityTime = session.lastActivityAt,
                deviceType = session.deviceType,
                browser = browser,
                location = session.location
            )
        }

        // 过滤
        if (!keyword.isNullOrBlank()) {
            onlineUsers = onlineUsers.filter {
                it.username.contains(keyword, ignoreCase = true) || it.realName?.contains(keyword, ignoreCase = true) == true || it.ipAddress?.contains(keyword, ignoreCase = true) == true
            }
        }

        // 分页
        val total = onlineUsers.size.toLong()
        val start = ((current - 1) * size).toInt()
        val end = minOf(start + size.toInt(), onlineUsers.size)
        val pageData = if (start < onlineUsers.size) {
            onlineUsers.subList(start, end)
        } else {
            emptyList()
        }

        // 构建分页结果
        logger.info("查询完成: total={}, current={}, size={}", total, current, pageData.size)
        return PageResult.of(pageData.map { it.toResp() }, total, current, size)
    }

    // ========== 私有辅助方法 ==========

    /**
     * 获取所有会话
     */
    private fun getAllSessions(): List<SystemSessionResp> {
        val keys = redisTemplate.keys("$SESSION_KEY_PREFIX*") ?: return emptyList()

        return keys.flatMap { key ->
            val internalUserId = key.removePrefix(SESSION_KEY_PREFIX)
            val membershipId = resolveMembershipUuid(internalUserId) ?: return@flatMap emptyList()
            val sessions = redisTemplate.opsForHash<String, String>().entries(key) ?: return@flatMap emptyList()

            sessions.map { (sessionId, sessionInfoJson) ->
                val sessionInfo = JacksonUtils.parseObject(sessionInfoJson, net.uiam.authn.domain.resp.SessionInfo::class.java)!!
                SystemSessionResp(
                    userId = membershipId,
                    sessionId = sessionId,
                    deviceType = sessionInfo.deviceType ?: "unknown",
                    deviceName = sessionInfo.deviceName ?: "Unknown Device",
                    ipAddress = sessionInfo.ipAddress ?: "",
                    userAgent = sessionInfo.userAgent,
                    createdAt = sessionInfo.createdAt.epochMsToUtcOrDefault(),
                    lastActivityAt = sessionInfo.lastActivityAt.epochMsToUtcOrDefault(),
                    location = sessionInfo.location
                )
            }
        }
    }

    private fun resolveMembershipUuid(internalUserId: String): String? {
        val membershipId = internalUserId.toLongOrNull() ?: return null
        val membership = membershipBaseService.getById(membershipId)
        if (membership?.id.isNullOrBlank()) {
            logger.warn("成员关系不存在或UUID缺失: membershipId={}", internalUserId)
            return null
        }
        return membership!!.id
    }

    /**
     * 构建会话 Key
     */
    private fun sessionKey(userId: String): String {
        return "$SESSION_KEY_PREFIX$userId"
    }

}
