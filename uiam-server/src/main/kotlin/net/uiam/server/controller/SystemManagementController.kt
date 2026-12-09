package net.uiam.server.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.system.ITenantResolverService
import jakarta.validation.constraints.NotBlank

/**
 * 系统管理控制器
 *
 * 提供系统级别的管理功能
 *
 * @author UIAM Team
 */
@Tag(name = "🔧 系统管理", description = "系统管理接口")
@RestController
@RequestMapping("/sysv1/management")
class SystemManagementController(
    private val redisLoginAttemptTracker: RedisLoginAttemptTracker,
    private val tenantResolverService: ITenantResolverService
) {

    /**
     * 解锁用户账户
     *
     * 清除用户的登录失败记录和锁定状态
     *
     * tenantId 收租户 uuid（UUID-only 外部契约，2026-10-03），
     * 服务端解析内部 id 拼装锁定键 `internalId:username`——键格式不变，存量锁定记录不受影响。
     */
    @PostMapping("/unlock-account")
    @RequiresPermission(value = ["system:user:unlock"])
    @Operation(
        summary = "解锁用户账户",
        description = "清除用户的登录失败记录和锁定状态，允许其重新登录"
    )
    fun unlockAccount(
        @RequestParam tenantId: String,
        @RequestParam @NotBlank username: String
    ): Map<String, Any> {
        val internalTenantId = tenantResolverService.getTenantByUuid(tenantId)?.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")
        val identifier = "${internalTenantId}:${username}"
        redisLoginAttemptTracker.unlock(identifier)

        return mapOf(
            "success" to true,
            "message" to "账户已解锁",
            "identifier" to identifier,
            "timestamp" to System.currentTimeMillis()
        )
    }
}
