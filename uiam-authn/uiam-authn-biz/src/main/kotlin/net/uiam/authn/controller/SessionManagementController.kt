package net.uiam.authn.controller

import net.uiam.authn.domain.resp.epochMsToUtcOrDefault
import net.uiam.authn.domain.resp.UserSessionResp
import net.uiam.authn.service.ISessionManagementService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.servlet.http.HttpServletRequest
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*

/**
 * 用户自助会话管理控制器
 *
 * 已认证用户查看和管理自己的在线会话
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Tag(name = "👤 用户会话", description = "查看和管理自己的在线会话")
@RestController
@RequestMapping("/v1/user/sessions")
class SessionManagementController(
    private val sessionManagementService: ISessionManagementService
) {

    @Operation(summary = "获取会话列表", description = "获取当前用户的所有活跃会话（分页）")
    @GetMapping
    fun getMySessions(
        request: HttpServletRequest,
        @RequestParam(defaultValue = "1") current: Long,
        @RequestParam(defaultValue = "20") size: Long
    ): PageResult<UserSessionResp> {
        val userId = RequestContext.requireUserId()
        val currentUserAgent = request.getHeader("User-Agent") ?: ""
        val currentIp = request.remoteAddr

        val all = sessionManagementService.getSessions(userId).map { data ->
            UserSessionResp(
                id = data.sessionId,
                ip = data.sessionInfo.ipAddress ?: "",
                location = data.sessionInfo.location,
                userAgent = data.sessionInfo.userAgent,
                deviceName = data.sessionInfo.deviceName ?: "Unknown Device",
                loginAt = data.sessionInfo.createdAt.epochMsToUtcOrDefault(),
                lastActiveAt = data.sessionInfo.lastActivityAt.epochMsToUtcOrDefault(),
                isCurrent = data.sessionInfo.userAgent == currentUserAgent
                    && data.sessionInfo.ipAddress == currentIp
            )
        }.sortedByDescending { it.lastActiveAt }

        // 内存分页
        val total = all.size.toLong()
        val start = ((current - 1) * size).toInt()
        val end = minOf(start + size.toInt(), all.size)
        val records = if (start < all.size) all.subList(start, end) else emptyList()
        return PageResult.of(records, total, current, size)
    }

    @Operation(summary = "撤销会话", description = "下线指定会话")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{sessionId}")
    fun removeSession(@PathVariable sessionId: String) {
        val userId = RequestContext.requireUserId()
        sessionManagementService.removeSession(userId, sessionId)
    }

    @Operation(summary = "撤销所有会话", description = "下线所有设备（强制登出）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping
    fun removeAllSessions() {
        val userId = RequestContext.requireUserId()
        sessionManagementService.removeAllSessions(userId)
    }
}
