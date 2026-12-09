package net.uiam.server.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authn.domain.query.*
import net.uiam.authn.domain.req.DeviceRegisterReq
import net.uiam.authn.domain.resp.DevicePolicyCheckResp
import net.uiam.authn.domain.resp.DeviceResp
import net.uiam.authn.domain.resp.UserDeviceResp
import net.uiam.authn.service.IUserDeviceService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService

/**
 * 设备管理 Controller
 *
 * 提供用户设备管理功能
 *
 * 路径前缀：/v1/user/devices
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Tag(name = "🖥️ 设备管理", description = "用户设备管理接口")
// 暂时禁用，待依赖服务实现后再启用
//@RestController("apiDeviceController")
@RequestMapping("/v1/user/devices")
class DeviceController(
    private val userDeviceService: IUserDeviceService,
    private val membershipBaseService: IMembershipBaseService
) {

    private fun resolveMembershipId(identifier: String): Long {
        membershipBaseService.getByUuid(identifier)?.internalId?.let { return it }
        return identifier.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID")
    }

    @Operation(summary = "注册设备", description = "用户登录时调用，记录设备信息")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/register")
    fun registerDevice(
        query: DeviceRegisterQuery,
        @RequestBody request: DeviceRegisterReq
    ): UserDeviceResp {
        return userDeviceService.registerDevice(resolveMembershipId(query.userId), request)
    }

    @Operation(summary = "检查设备策略", description = "登录前检查是否允许新设备登录")
    @GetMapping("/policy/check")
    fun checkDevicePolicy(query: DevicePolicyCheckQuery): DevicePolicyCheckResp {
        return userDeviceService.checkDevicePolicy(resolveMembershipId(query.userId), query.deviceType)
    }

    @Operation(summary = "获取用户的所有设备", description = "列出用户的所有设备（已吊销的也会显示）")
    @GetMapping("/user/{userId}")
    fun getUserDevices(
        @Parameter(description = "用户ID", required = true)
        @PathVariable userId: String
    ): PageResult<DeviceResp> {
        return (userDeviceService.getUserDevices(resolveMembershipId(userId))).toPageAll()
    }

    @Operation(summary = "吊销指定设备", description = "吊销用户指定ID的设备")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{deviceId}")
    fun revokeDevice(
        @Parameter(description = "设备ID", required = true)
        @PathVariable deviceId: String,
        query: DeviceRevokeQuery
    ) {
        userDeviceService.revokeDevice(resolveMembershipId(query.userId), deviceId, query.reason)
    }

    @Operation(summary = "吊销所有设备", description = "吊销用户的所有设备（用于重置）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/user/{userId}/all")
    fun revokeAllDevices(
        @Parameter(description = "用户ID", required = true)
        @PathVariable userId: String,
        query: DeviceRevokeAllQuery
    ) {
        userDeviceService.revokeAllDevices(resolveMembershipId(userId), query.reason)
    }

    @Operation(summary = "信任设备", description = "标记设备为受信任（跳过 MFA）")
    @PostMapping("/{deviceId}/trust")
    fun trustDevice(
        @Parameter(description = "设备ID", required = true)
        @PathVariable deviceId: String,
        query: DeviceTrustQuery
    ) {
        userDeviceService.trustDevice(resolveMembershipId(query.userId), deviceId)
    }

    @Operation(summary = "取消信任设备", description = "取消设备的受信任状态")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{deviceId}/trust")
    fun untrustDevice(
        @Parameter(description = "设备ID", required = true)
        @PathVariable deviceId: String,
        query: DeviceTrustQuery
    ) {
        userDeviceService.untrustDevice(resolveMembershipId(query.userId), deviceId)
    }

    @Operation(summary = "清理过期设备", description = "系统定时任务调用，清理超过 N 天未活跃的设备")
    @PostMapping("/clean")
    fun cleanIdleDevices(query: IdleDeviceCleanQuery): Int {
        return userDeviceService.cleanIdleDevices(query.idleDays)
    }
}
