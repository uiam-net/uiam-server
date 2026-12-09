package net.uiam.authn.controller.tenant

// import net.uiam.authn.domain.query.AccessCheckQuery  // TODO: 暂时禁用，因为相关 Query 类缺失
// import net.uiam.authn.domain.query.PermissionListQuery
// import net.uiam.authn.domain.query.AccessRevokeQuery
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authn.domain.req.ApplicationSpaceBatchGrantReq
import net.uiam.authn.domain.req.ApplicationSpaceGrantReq
import net.uiam.authn.domain.req.ApplicationSpacePermissionsUpdateReq
import net.uiam.authn.domain.resp.ApplicationSpaceResp
import net.uiam.authn.service.IApplicationSpaceService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.resp.SpaceResp
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 租户管理员 - 应用空间关联 Controller
 *
 * 提供租户管理员管理应用访问空间权限的 API
 *
 * 路径前缀：/tenant/applications-spaces
 *
 * @author UIAM Team
 * @since 2026-02-22
 */
@Tag(name = "🔗 应用空间关联（租户管理）", description = "租户管理员管理应用的空间访问权限")
@RestController("tenantApplicationSpaceController")
// 双前缀 = 弃用窗口：旧 /tenant/applications-spaces（REST 标准版本族+kebab 前的新路径为
// /admv1/application-spaces），旧前缀一个发布周期后移除
@RequestMapping("/admv1/application-spaces", "/tenant/applications-spaces")
class ApplicationSpaceController(
    private val applicationSpaceService: IApplicationSpaceService
) {

    /**
     * 授权应用访问空间
     */
    @PostMapping("/grant")
    @RequiresPermission(value = ["tenant:application:update"])
    @Operation(summary = "授权应用访问空间", description = "授权指定应用访问某个空间")
    fun grantAccess(@Valid @RequestBody request: ApplicationSpaceGrantReq): ApplicationSpaceResp {
        return applicationSpaceService.grantAccess(
            applicationId = request.applicationId,
            spaceId = request.spaceId,
            permissions = request.permissions,
            createdBy = request.createdBy,
            expiresAt = request.expiresAt
        )
    }

    // TODO: 暂时禁用此功能，因为相关 Query 类缺失
    // AccessRevokeQuery, PermissionListQuery
    // AccessCheckQuery

    /**
     * 撤销应用对空间的访问权限
     */
    // TODO: 暂时禁用此功能，因为相关 Query 类缺失
    // AccessRevokeQuery
    // @DeleteMapping("/revoke")
    // fun revokeAccess(
    //     query: AccessRevokeQuery
    // ) {
    //     applicationSpaceService.revokeAccess(query.applicationId, query.spaceId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID").toLong())
    // }

    /**
     * 获取应用可以访问的所有空间
     */
    @GetMapping("/applications/{applicationId}/spaces")
    fun getAccessibleSpaces(
        @PathVariable("applicationId") applicationId: String
    ): PageResult<SpaceResp> {
        return (applicationSpaceService.getAccessibleSpaces(applicationId)).toPageAll()
    }

    /**
     * 获取可以访问指定空间的所有应用ID
     */
    @GetMapping("/spaces/{spaceId}/applications")
    fun getAuthorizedApplications(
        @PathVariable("spaceId") spaceId: String
    ): PageResult<String> {
        return (applicationSpaceService.getAuthorizedApplications(spaceId)).toPageAll()
    }

    /**
     * 检查应用是否有权限访问空间
     */
    // TODO: 暂时禁用此功能，因为相关 Query 类缺失
    // AccessCheckQuery
    // @GetMapping("/check-access")
    // @Operation(summary = "检查访问权限", description = "检查应用是否有权限访问指定空间")
    // fun hasAccess(query: AccessCheckQuery): Boolean {
    //     return applicationSpaceService.hasAccess(query.applicationId, query.spaceId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID").toLong())
    // }

    /**
     * 获取应用在空间中的权限
     */
    // TODO: 暂时禁用此功能，因为相关 Query 类缺失
    // PermissionListQuery
    // @GetMapping("/permissions")
    // @Operation(summary = "获取空间权限", description = "获取应用在指定空间中的权限列表")
    // fun getPermissions(query: PermissionListQuery): List<String> {
    //     return applicationSpaceService.getPermissions(query.applicationId.toString(), query.spaceId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID").toLong())
    // }

    /**
     * 更新应用在空间中的权限
     */
    @PutMapping("/permissions")
    @RequiresPermission(value = ["tenant:application:update"])
    @Operation(summary = "更新应用空间权限", description = "更新应用在指定空间中的权限列表")
    fun updatePermissions(@Valid @RequestBody request: ApplicationSpacePermissionsUpdateReq) {
        applicationSpaceService.updatePermissions(request.applicationId, request.spaceId, request.permissions)
    }

    /**
     * 批量授权应用访问多个空间（REST 标准 R3 §1.1：关系写 = 子资源批量创建 batch）
     */
    @PostMapping("/batch")
    @RequiresPermission(value = ["tenant:application:update"])
    @Operation(summary = "批量授权应用访问空间", description = "批量授权应用访问多个空间；响应 BatchResultResp（succeeded = 授权成功的 spaceId）")
    fun batchGrantAccess(@Valid @RequestBody request: ApplicationSpaceBatchGrantReq): net.uiam.core.domain.resp.BatchResultResp {
        applicationSpaceService.batchGrantAccess(
            applicationId = request.applicationId,
            spaceIds = request.spaceIds,
            permissions = request.permissions,
            createdBy = request.createdBy
        )
        return net.uiam.core.domain.resp.BatchResultResp.of(request.spaceIds)
    }

    /**
     * 旧形态（弃用窗口）：POST .../batch-grant 将在一个发布周期后移除（R3 §1.1 batch）
     */
    @Deprecated("改用 POST /admv1/application-spaces/batch，本路径将在一个发布周期后移除")
    @Operation(summary = "批量授权应用访问空间（旧路径，已弃用）")
    @PostMapping("/batch-grant")
    @RequiresPermission(value = ["tenant:application:update"])
    fun batchGrantAccessLegacy(@Valid @RequestBody request: ApplicationSpaceBatchGrantReq): net.uiam.core.domain.resp.BatchResultResp {
        return batchGrantAccess(request)
    }

    /**
     * 撤销应用的所有空间访问权限
     */
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/applications/{applicationId}/all")
    @RequiresPermission(value = ["tenant:application:update"])
    fun revokeAllAccess(
        @PathVariable("applicationId") applicationId: String
    ) {
        applicationSpaceService.revokeAllAccess(applicationId)
    }
}
