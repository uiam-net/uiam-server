package net.uiam.core.controller.tenant

import net.uiam.authn.domain.resp.epochMsToUtcOrDefault
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantService
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import net.uiam.authn.domain.resp.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * 租户会话管理 Controller
 *
 * 提供租户管理员级别的会话管理功能：
 * - 查询本租户的活跃会话
 * - 会话详情查看
 * - 强制登出
 * - 在线用户管理
 *
 * 路径前缀：/admv1/tenant/sessions
 *
 * @author UIAM Team
 * @since 2026-03-08
 */
@Tag(name = "🔐 租户会话管理", description = "租户管理员查看和管理本租户的用户会话")
@RestController
@RequestMapping("/admv1/tenant/sessions")
class TenantSessionController(
    private val redisTemplate: RedisTemplate<String, String>,
    private val membershipBaseService: IMembershipBaseService,
    private val tenantService: ITenantService,
    private val roleCheckService: IRoleCheckService
) : BaseController() {

    private val logger = LoggerFactory.getLogger(TenantSessionController::class.java)

    companion object {
        private const val SESSION_KEY_PREFIX = "session:user:"
    }

    /**
     * 检查租户管理员权限
     */
    private fun requireTenantAdmin() {
        val hasPermission = roleCheckService.isTenantAdmin() || roleCheckService.isSystemAdmin()
        if (!hasPermission) {
            throw org.springframework.security.access.AccessDeniedException("仅租户管理员可执行此操作")
        }
    }

    /**
     * 检查空间上下文
     */
    private fun requireSpaceContext() {
        if (!RequestContext.hasSpace()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")
        }
    }

    /**
     * 获取当前空间ID
     */
    private fun getSpaceId(): Long {
        return RequestContext.requireSpaceId()
    }

    /**
     * 查询本租户的活跃会话（分页）
     *
     * GET /admv1/tenant/sessions?current=1&size=20&userId=&keyword=
     *
     * @param current 当前页码
     * @param size 每页大小
     * @param userId 用户ID（可选）
     * @param keyword 关键字搜索（设备名、IP地址）
     * @return 会话列表（分页）
     */
    @Operation(summary = "查询本租户的活跃会话", description = "租户管理员查看本租户的所有活跃用户会话")
    @GetMapping
    fun listTenantSessions(
        @RequestParam(defaultValue = "1") current: Long,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(name = "user_id", required = false) userId: String?,
        @RequestParam(required = false) keyword: String?
    ): PageResult<SystemSessionResp> {
        requireTenantAdmin()
        requireSpaceContext()

        val tenantCode = RequestContext.requireTenantCode()
        val spaceId = getSpaceId()
        logger.info("查询租户会话列表: tenantCode={}, spaceId={}, current={}, size={}, userId={}, keyword={}", tenantCode, spaceId, current, size, userId, keyword)

        // 获取本租户的所有会话
        val tenantSessions = getTenantSessions(tenantCode)

        // 过滤
        var filteredSessions = tenantSessions
        if (!userId.isNullOrBlank()) {
            filteredSessions = filteredSessions.filter { it.userId == userId }
        }
        if (!keyword.isNullOrBlank()) {
            filteredSessions = filteredSessions.filter {
                it.deviceName.contains(keyword, ignoreCase = true) ||
                it.ipAddress?.contains(keyword, ignoreCase = true) == true ||
                it.location?.contains(keyword, ignoreCase = true) == true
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
        logger.info("查询完成: tenantCode={}, total={}, current={}, size={}", tenantCode, total, current, pageData.size)
        return PageResult.of(pageData.map { it.toResp() }, total, current, size)
    }

    /**
     * 获取会话详情
     *
     * GET /admv1/tenant/sessions/{userId}/{sessionId}
     *
     * @param userId 用户ID
     * @param sessionId 会话ID
     * @return 会话详情
     */
    @Operation(summary = "获取会话详情", description = "查看指定会话的详细信息")
    @GetMapping("/{userId}/{sessionId}")
    fun getTenantSessionDetail(
        @PathVariable userId: String,
        @PathVariable sessionId: String
    ): SystemSessionResp {
        requireTenantAdmin()
        val tenantCode = RequestContext.requireTenantCode()

        // 验证用户属于当前租户（使用新的 Membership 模型）。
        // 「查不到」与「不属于当前租户」同码同形（404 membership_not_found + 中性文案，防枚举）
        val membership = membershipBaseService.getByUuid(userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val membershipInternalId = membership.internalId
            ?: throw NoSuchElementException("成员关系内部ID不存在: membershipId=$userId")

        // 验证成员属于当前租户（通过查询租户）；原始归属信息只进日志
        val tenant = tenantService.getTenantByCode(tenantCode)
        if (tenant == null || tenant.internalId != membership.internalTenantId) {
            logger.warn("用户不属于当前租户: membershipId={}, tenantCode={}", userId, tenantCode)
            throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        }

        val key = sessionKey(membershipInternalId.toString())
        val sessionInfoJson = redisTemplate.opsForHash<String, String>().get(key, sessionId)
            ?: throw NoSuchElementException("会话不存在: userId=$userId, sessionId=$sessionId")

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
     * DELETE /admv1/tenant/sessions/{userId}/{sessionId}
     *
     * @param userId 用户ID
     * @param sessionId 会话ID
     */
    @Operation(summary = "强制登出", description = "强制指定会话登出")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{userId}/{sessionId}")
    @RequiresPermission(value = ["tenant:sessions:revoke"])
    fun revokeTenantSession(
        @PathVariable userId: String,
        @PathVariable sessionId: String
    ) {
        requireTenantAdmin()
        val tenantCode = RequestContext.requireTenantCode()

        // 验证用户属于当前租户（使用新的 Membership 模型）。
        // 「查不到」与下方「不属于当前租户」同码同形（防枚举）：detail 不回显 membershipId
        val membership = membershipBaseService.getByUuid(userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val membershipInternalId = membership.internalId
            ?: throw IllegalArgumentException("成员关系内部ID不存在: membershipId=$userId")

        // 验证成员属于当前租户（中性文案不泄露跨租户存在性，细节记 warn 日志）
        val tenant = tenantService.getTenantByCode(tenantCode)
        if (tenant == null || tenant.internalId != membership.internalTenantId) {
            logger.warn("用户不属于当前租户: membershipId={}, tenantCode={}", userId, tenantCode)
            throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        }

        logger.info("强制登出: tenantCode={}, userId={}, sessionId={}", tenantCode, userId, sessionId)

        val key = sessionKey(membershipInternalId.toString())
        val deleted = redisTemplate.opsForHash<String, String>().delete(key, sessionId)

        if (deleted == null || deleted == 0L) {
            throw NoSuchElementException("会话不存在: userId=$userId, sessionId=$sessionId")
        }

        logger.info("强制登出成功: tenantCode={}, userId={}, sessionId={}", tenantCode, userId, sessionId)
    }

    /**
     * 查询本租户的在线用户列表（分页）
     *
     * GET /admv1/tenant/sessions/online-users?current=1&size=20&keyword=
     *
     * @param current 当前页码
     * @param size 每页大小
     * @param keyword 关键字搜索（用户名、姓名、IP地址）
     * @return 在线用户列表（分页）
     */
    @Operation(summary = "查询本租户的在线用户", description = "查看当前租户的所有在线用户")
    @GetMapping("/online-users")
    fun listTenantOnlineUsers(
        @RequestParam(defaultValue = "1") current: Long,
        @RequestParam(defaultValue = "20") size: Long,
        @RequestParam(required = false) keyword: String?
    ): PageResult<OnlineUserResp> {
        requireTenantAdmin()
        val tenantCode = RequestContext.requireTenantCode()

        logger.info("查询租户在线用户列表: tenantCode={}, current={}, size={}, keyword={}", tenantCode, current, size, keyword)

        // 获取本租户的所有会话
        val tenantSessions = getTenantSessions(tenantCode)

        // 构建在线用户列表（每个会话一条记录）
        var onlineUsers = tenantSessions.map { session ->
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
                it.username.contains(keyword, ignoreCase = true) ||
                it.realName?.contains(keyword, ignoreCase = true) == true ||
                it.ipAddress?.contains(keyword, ignoreCase = true) == true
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
        logger.info("查询完成: tenantCode={}, total={}, current={}, size={}", tenantCode, total, current, pageData.size)
        return PageResult.of(pageData.map { it.toResp() }, total, current, size)
    }

    // ========== 私有辅助方法 ==========

    /**
     * 获取本租户的所有会话
     */
    private fun getTenantSessions(tenantCode: String): List<SystemSessionResp> {
        // 通过租户代码查询租户ID
        val tenant = tenantService.getTenantByCode(tenantCode)
        if (tenant == null) {
            logger.warn("租户不存在: tenantCode={}", tenantCode)
            return emptyList()
        }

        val tenantId = tenant.internalId!!

        logger.debug("获取租户会话: tenantCode={}, tenantId={}", tenantCode, tenantId)

        // 获取所有会话
        val keys = redisTemplate.keys("$SESSION_KEY_PREFIX*") ?: return emptyList()

        return keys.mapNotNull { key ->
            val internalUserId = key.removePrefix(SESSION_KEY_PREFIX)
            val sessions = redisTemplate.opsForHash<String, String>().entries(key) ?: return@mapNotNull null

            // 查询成员关系信息，检查是否属于当前租户（使用新的 Membership 模型）
            val membership = try {
                internalUserId.toLongOrNull()?.let { membershipBaseService.getById(it) }
            } catch (e: Exception) {
                null
            }

            // 如果成员关系不存在或不属于当前租户，跳过
            if (membership == null || membership.internalTenantId != tenantId || membership.id.isNullOrBlank()) {
                return@mapNotNull null
            }

            sessions.map { (sessionId, sessionInfoJson) ->
                val sessionInfo = JacksonUtils.parseObject(sessionInfoJson, net.uiam.authn.domain.resp.SessionInfo::class.java)!!
                SystemSessionResp(
                    userId = membership.id!!,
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
        }.flatten()
    }

    /**
     * 构建会话 Key
     */
    private fun sessionKey(userId: String): String {
        return "$SESSION_KEY_PREFIX$userId"
    }
}
