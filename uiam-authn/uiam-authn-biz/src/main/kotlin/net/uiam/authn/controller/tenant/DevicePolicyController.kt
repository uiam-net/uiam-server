package net.uiam.authn.controller.tenant

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.enums.SpecialRoleEnum
import net.uiam.authn.domain.query.UserAllDeviceRevokeQuery
import net.uiam.authn.domain.query.UserDeviceRevokeQuery
import net.uiam.authn.domain.req.DevicePolicyUpdateReq
import net.uiam.authn.domain.resp.DevicePolicyResp
import net.uiam.authn.domain.resp.DevicePolicyStatisticsResp
import net.uiam.authn.domain.resp.DevicesByType
import net.uiam.authn.domain.resp.UserDeviceResp
import net.uiam.authn.service.IDeviceManagementService
import net.uiam.core.context.RequestContext
import net.uiam.core.util.SecurityUtils
import net.uiam.core.exception.throwError
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 管理端 - 设备策略管理 Controller
 *
 * 提供管理端配置设备策略的 API
 *
 * 路径前缀：/admv1/device-policies
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Tag(name = "🔐 租户设备策略管理", description = "管理端设备策略配置")
@RestController("admDevicePolicyController")
@RequestMapping("/admv1/device-policies")
class DevicePolicyController(
    private val deviceManagementService: IDeviceManagementService,
    private val membershipBaseService: IMembershipBaseService,
    private val tenantBaseService: ITenantBaseService
) {

    private fun isSystemAdmin(): Boolean {
        return SecurityUtils.hasRole(SpecialRoleEnum.SYSTEM_ADMIN.code)
    }

    private fun resolveTenantId(requestedTenantId: String? = null): Long {
        if (!requestedTenantId.isNullOrBlank() && isSystemAdmin()) {
            tenantBaseService.getByUuid(requestedTenantId)?.internalId?.let { return it }
            return requestedTenantId.toLongOrNull()
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        }
        return RequestContext.requireTenantId()
    }

    private fun resolveMembershipId(identifier: String): Long {
        membershipBaseService.getByUuid(identifier)?.internalId?.let { return it }
        return identifier.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID")
    }

    /**
     * 获取所有设备策略
     *
     * GET /admv1/device-policies
     */
    @GetMapping
    @Operation(summary = "获取租户设备策略列表", description = "获取当前租户的所有设备策略配置")
    fun getTenantDevicePolicies(
        @RequestParam(name = "tenant_id", required = false) tenantId: String?
    ): PageResult<DevicePolicyResp> {
        val resolvedTenantId = resolveTenantId(tenantId)
        val deviceTypes = listOf(
            DevicePolicyResp.DEVICE_TYPE_IOS,
            DevicePolicyResp.DEVICE_TYPE_ANDROID,
            DevicePolicyResp.DEVICE_TYPE_WEB,
            DevicePolicyResp.DEVICE_TYPE_DESKTOP
        )

        return (deviceTypes.map { deviceType ->
            deviceManagementService.getDevicePolicy(resolvedTenantId, deviceType)
        }).toPageAll()
    }

    /**
     * 获取指定设备类型的策略
     *
     * GET /admv1/device-policies/{deviceType}
     */
    @GetMapping("/{deviceType}")
    @Operation(summary = "获取设备策略详情", description = "获取指定设备类型的策略配置")
    fun getDevicePolicy(
        @Parameter(description = "设备类型：ios, android, web, desktop") @PathVariable("deviceType") deviceType: String,
        @RequestParam(name = "tenant_id", required = false) tenantId: String?
    ): DevicePolicyResp {
        val resolvedTenantId = resolveTenantId(tenantId)
        val validTypes = listOf(
            DevicePolicyResp.DEVICE_TYPE_IOS,
            DevicePolicyResp.DEVICE_TYPE_ANDROID,
            DevicePolicyResp.DEVICE_TYPE_WEB,
            DevicePolicyResp.DEVICE_TYPE_DESKTOP
        )

        if (deviceType !in validTypes) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的设备类型: $deviceType")
        }

        return deviceManagementService.getDevicePolicy(resolvedTenantId, deviceType)
    }

    /**
     * 更新设备策略
     *
     * PUT /admv1/device-policies/{deviceType}
     */
    @PutMapping("/{deviceType}")
    @RequiresPermission(value = ["tenant:device_policy:update"])
    @Operation(summary = "更新设备策略", description = "更新指定设备类型的策略配置")
    fun updateDevicePolicy(
        @Parameter(description = "设备类型：ios, android, web, desktop") @PathVariable("deviceType") deviceType: String,
        @RequestParam(name = "tenant_id", required = false) tenantId: String?,
        @Valid @RequestBody request: DevicePolicyUpdateReq
    ): DevicePolicyResp {
        val resolvedTenantId = resolveTenantId(tenantId)
        val validTypes = listOf(
            DevicePolicyResp.DEVICE_TYPE_IOS,
            DevicePolicyResp.DEVICE_TYPE_ANDROID,
            DevicePolicyResp.DEVICE_TYPE_WEB,
            DevicePolicyResp.DEVICE_TYPE_DESKTOP
        )

        if (deviceType !in validTypes) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的设备类型: $deviceType")
        }

        // 验证参数
        if (request.maxConcurrent < -1) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "最大并发数不能小于-1")
        }
        if (request.maxTotal < -1) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "最大总数不能小于-1")
        }
        if (request.maxConcurrent > request.maxTotal && request.maxTotal != -1) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "最大并发数不能大于最大总数")
        }
        if (request.idleTimeoutMinutes < 0) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "空闲超时时间不能小于0")
        }

        val validStrategies = listOf<String>(
            DevicePolicyResp.KICK_STRATEGY_OLDEST,
            DevicePolicyResp.KICK_STRATEGY_NEWEST,
            DevicePolicyResp.KICK_STRATEGY_ALL
        )
        if (request.kickStrategy !in validStrategies) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的踢出策略: ${request.kickStrategy}")
        }

        val policy = deviceManagementService.getDevicePolicy(resolvedTenantId, deviceType)

        val deviceTypeName = when (deviceType) {
            DevicePolicyResp.DEVICE_TYPE_IOS -> "iOS"
            DevicePolicyResp.DEVICE_TYPE_ANDROID -> "Android"
            DevicePolicyResp.DEVICE_TYPE_WEB -> "Web浏览器"
            DevicePolicyResp.DEVICE_TYPE_DESKTOP -> "桌面应用"
            else -> "未知设备"
        }
        val kickStrategyName = when (request.kickStrategy) {
            DevicePolicyResp.KICK_STRATEGY_OLDEST -> "踢出最旧设备"
            DevicePolicyResp.KICK_STRATEGY_NEWEST -> "拒绝新登录"
            DevicePolicyResp.KICK_STRATEGY_ALL -> "踢出全部同类型设备"
            else -> "未知策略"
        }

        val updatedPolicy = DevicePolicyResp(
            id = policy.id,
            deviceType = request.deviceType,
            deviceTypeName = deviceTypeName,
            maxConcurrent = request.maxConcurrent,
            maxTotal = request.maxTotal,
            kickStrategy = request.kickStrategy,
            kickStrategyName = kickStrategyName,
            idleTimeoutMinutes = request.idleTimeoutMinutes,
            isEnabled = request.isEnabled,
            createdAt = policy.createdAt,
            updatedAt = policy.updatedAt
        )

        logger.info(
            "租户更新设备策略: tenantId={}, deviceType={}, maxConcurrent={}, maxTotal={}",
            resolvedTenantId, deviceType, request.maxConcurrent, request.maxTotal
        )

        return updatedPolicy
    }

    /**
     * 获取用户的设备列表
     *
     * GET /admv1/device-policies/users/{userId}/devices
     */
    @GetMapping("/users/{userId}/devices")
    @Operation(summary = "获取用户设备列表", description = "管理员查看指定用户的所有设备")
    fun getUserDevices(
        @PathVariable @Parameter(description = "用户ID") userId: String
    ): PageResult<UserDeviceResp> {
        val devices = deviceManagementService.getActiveDevices(resolveMembershipId(userId))
        return devices.toPageAll()
    }

    /**
     * 强制吊销用户的所有设备
     *
     * DELETE /admv1/device-policies/users/{userId}/devices
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/users/{userId}/devices")
    @RequiresPermission(value = ["tenant:device_policy:revoke"])
    @Operation(summary = "强制吊销用户设备", description = "管理员强制吊销指定用户的所有设备")
    fun revokeUserAllDevices(
        @PathVariable @Parameter(description = "用户ID") userId: String,
        query: UserAllDeviceRevokeQuery
    ) {
        deviceManagementService.revokeAllDevices(resolveMembershipId(userId), query.reason)
    }

    /**
     * 强制吊销用户的指定设备
     *
     * DELETE /admv1/device-policies/users/{userId}/devices/{deviceId}
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/users/{userId}/devices/{deviceId}")
    @RequiresPermission(value = ["tenant:device_policy:revoke"])
    @Operation(summary = "强制吊销指定设备", description = "管理员强制吊销指定用户的指定设备")
    fun revokeUserDevice(
        @PathVariable @Parameter(description = "用户ID") userId: String,
        @PathVariable @Parameter(description = "设备ID") deviceId: String,
        query: UserDeviceRevokeQuery
    ) {
        deviceManagementService.revokeDevice(resolveMembershipId(userId), deviceId, query.reason)
    }

    /**
     * 清理空闲超时的设备
     *
     * POST /admv1/device-policies/cleanup-idle
     */
    @PostMapping("/cleanup-idle")
    @RequiresPermission(value = ["tenant:device_policy:cleanup"])
    @Operation(summary = "清理空闲设备", description = "清理所有空闲超时的设备会话")
    fun cleanupIdleDevices() {
        if (!isSystemAdmin()) {
            throw org.springframework.security.access.AccessDeniedException("仅系统管理员可执行空闲会话清理")
        }
        deviceManagementService.cleanupIdleDevices()
    }

    private val logger = org.slf4j.LoggerFactory.getLogger(DevicePolicyController::class.java)
}
