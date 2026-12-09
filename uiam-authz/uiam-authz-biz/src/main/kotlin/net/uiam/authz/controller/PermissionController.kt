package net.uiam.authz.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.PermissionExplainReq
import net.uiam.authz.domain.req.PermissionRecommendationReq
import net.uiam.authz.domain.resp.DataScopeResult
import net.uiam.authz.domain.resp.PermissionExplainResp
import net.uiam.authz.domain.resp.PermissionRecommendationResp
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.impl.PermissionExplanationService
import net.uiam.authz.service.impl.PermissionRecommendationService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.authz.domain.resp.PermissionResp
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.*

/**
 * 权限查询控制器
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Tag(name = "🔑 权限查询", description = "用户权限查询、角色检查、数据权限范围")
@RestController("authzPermissionController")
@RequestMapping("/admv1/permissions")
class PermissionController(
    private val permissionService: IPermissionService,
    private val permissionExplanationService: PermissionExplanationService,
    private val permissionRecommendationService: PermissionRecommendationService
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(PermissionController::class.java)

    private fun requireSpaceContext() {
        if (!RequestContext.hasSpace()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文未设置，请提供 X-Space-Id Header")
        }
    }

    private fun resolveSpaceId(): Long {
        return RequestContext.requireSpaceId()
    }

    private fun resolveTenantId(): Long {
        return RequestContext.requireTenantId()
    }

    /**
     * 获取权限树
     *
     * 返回系统中所有权限的树形结构
     */
    @Operation(summary = "获取权限树", description = "获取系统中所有权限的树形结构")
    @GetMapping("/tree")
    fun getPermissionTree(): PageResult<PermissionResp> {
        requireSpaceContext()
        val spaceId = resolveSpaceId()
        val tenantId = resolveTenantId()

        logger.info("获取权限树: tenantId={}, spaceId={}", tenantId, spaceId)
        return (permissionService.getPermissionTree(spaceId, tenantId)).toPageAll()
    }

    /**
     * 获取用户的所有有效角色
     */
    @GetMapping("/user/{userId}/roles")
    fun getUserEffectiveRoles(@PathVariable userId: String): PageResult<RoleResp> {
        return (permissionService.getUserEffectiveRoles(userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"))).toPageAll()
    }

    /**
     * 获取用户的数据权限范围
     */
    @GetMapping("/user/{userId}/data-scope")
    fun getUserDataScope(@PathVariable userId: String): DataScopeResult {
        return permissionService.getUserDataScope(userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"))
    }

    /**
     * 检查用户是否拥有角色
     */
    @GetMapping("/user/{userId}/has-role/{roleId}")
    fun hasRole(
        @PathVariable userId: String,
        @PathVariable roleId: String
    ): Boolean {
        return permissionService.hasRole(
            userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
            roleId
        )
    }

    /**
     * 检查用户是否拥有任意角色
     */
    @PostMapping("/user/{userId}/has-any-role")
    @RequiresPermission(value = ["tenant:permission:view"])
    fun hasAnyRole(
        @PathVariable userId: String,
        @RequestBody roleIds: List<String>
    ): Boolean {
        return permissionService.hasAnyRole(userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
            roleIds
        )
    }

    /**
     * 检查用户是否拥有指定角色代码
     */
    @GetMapping("/user/{userId}/has-role-code/{roleCode}")
    fun hasRoleCode(
        @PathVariable userId: String,
        @PathVariable roleCode: String
    ): Boolean {
        return permissionService.hasRoleCode(
            userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
            roleCode
        )
    }

    /**
     * 检查用户是否拥有任意角色代码
     */
    @PostMapping("/user/{userId}/has-any-role-code")
    @RequiresPermission(value = ["tenant:permission:view"])
    fun hasAnyRoleCode(
        @PathVariable userId: String,
        @RequestBody roleCodes: List<String>
    ): Boolean {
        return permissionService.hasAnyRoleCode(
            userId.toLongOrNull() ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID"),
            roleCodes
        )
    }

    /**
     * AI 生成用户权限解释（只读，不落库）
     */
    @Operation(
        summary = "AI 解释用户权限",
        description = "装配成员的有效角色/权限/数据范围，生成中文解释；内容为系统当前配置的描述，" +
            "不构成授权决策。未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/explain")
    @RequiresPermission(value = ["tenant:permission:view"])
    fun explainUserPermissions(@Valid @RequestBody request: PermissionExplainReq): PermissionExplainResp {
        val tenantId = resolveTenantId()
        logger.info("AI 解释用户权限: tenantId={}, userId={}", tenantId, request.userId)
        return permissionExplanationService.explain(request)
    }

    /**
     * AI 权限集推荐（只读，不落库）
     */
    @Operation(
        summary = "AI 权限集推荐",
        description = "把业务需求描述翻译成权限目录子集（每项带理由，白名单钳制）；" +
            "推荐由管理员确认后并入勾选，保存仍走赋权接口。目录超 400 条确定性截断。" +
            "未配置 uiam.ai.llm 时报 AI_NOT_CONFIGURED"
    )
    @PostMapping("/recommendations")
    @RequiresPermission(value = ["tenant:permission:view"])
    fun recommendPermissions(@RequestBody request: PermissionRecommendationReq): PermissionRecommendationResp {
        logger.info("AI 权限集推荐: tenantId={}", resolveTenantId())
        return permissionRecommendationService.recommend(request.requirement)
    }
}
