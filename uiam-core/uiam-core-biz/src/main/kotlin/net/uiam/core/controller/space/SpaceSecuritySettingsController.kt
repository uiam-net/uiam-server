package net.uiam.core.controller.space

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.req.SpaceSecuritySettingsUpdateReq
import net.uiam.core.domain.resp.SpaceSecuritySettingsResp
import net.uiam.core.service.space.ISpaceSecuritySettingsService
import net.uiam.core.service.user.ISpaceService

/**
 * 空间安全设置 Controller
 *
 * @description
 * 提供空间级别的安全策略管理 API：
 * - 查询空间安全设置（显示继承关系）
 * - 更新空间安全设置（检查覆盖权限）
 *
 * 路径前缀：/admv1/spaces
 *
 * @note
 * - 路径设计避免使用 `current`，因为 TenantResolverFilter 不支持它
 * - 前端应从 spaceStore.currentSpace 获取 spaceId，然后调用 `/spaces/{spaceId}/security-settings`
 *
 * @since 2026-03-22
 */
@Tag(name = "🔐 空间安全设置", description = "管理空间级别的安全策略配置")
@RestController
@RequestMapping("/admv1/spaces")
class SpaceSecuritySettingsController(
    private val spaceSecuritySettingsService: ISpaceSecuritySettingsService,
    private val spaceService: ISpaceService
) {

    private val logger = org.slf4j.LoggerFactory.getLogger(SpaceSecuritySettingsController::class.java)

    private fun requireSpaceInternalId(spaceId: String): Long {
        return spaceService.getByUuid(spaceId)?.internalId
            ?: throw NoSuchElementException("空间不存在: $spaceId")
    }

    /**
     * 获取空间安全设置
     *
     * GET /admv1/spaces/{spaceId}/security-settings
     *
     * @param spaceId 空间 ID
     * @return 空间安全设置
     */
    @GetMapping("/{spaceId}/security-settings")
    @Operation(
        summary = "获取空间安全设置",
        description = "查询指定空间的安全策略配置，包括密码策略、登录风控策略、会话策略及其生效来源"
    )
    fun getSpaceSecuritySettings(
        @Parameter(description = "空间 ID", required = true)
        @PathVariable
        spaceId: String
    ): SpaceSecuritySettingsResp {
        logger.debug("获取空间安全设置：spaceId={}", spaceId)

        return spaceSecuritySettingsService.getSpaceSecuritySettings(requireSpaceInternalId(spaceId))
            ?: throw NoSuchElementException("空间不存在: $spaceId")
    }

    /**
     * 更新空间安全设置
     *
     * PUT /admv1/spaces/{spaceId}/security-settings
     *
     * @param spaceId 空间 ID
     * @param request 更新请求
     * @return 更新后的空间安全设置
     */
    @PutMapping("/{spaceId}/security-settings")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间安全设置",
        description = "更新空间安全设置：空间ID #{#spaceId}",
        targetType = "SpaceSecuritySettings",
        targetId = "#spaceId",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordBody = false
    )
    @RequiresPermission(value = ["tenant:space:update"])
    @Operation(
        summary = "更新空间安全设置",
        description = "更新指定空间的安全策略配置。密码策略通过专门的字段存储，不在此接口更新。"
    )
    fun updateSpaceSecuritySettings(
        @Parameter(description = "空间 ID", required = true)
        @PathVariable
        spaceId: String,
        @RequestBody
        request: SpaceSecuritySettingsUpdateReq
    ): SpaceSecuritySettingsResp {
        logger.debug("更新空间安全设置：spaceId={}", spaceId)

        return spaceSecuritySettingsService.updateSpaceSecuritySettings(requireSpaceInternalId(spaceId), request)
    }

    /**
     * 恢复空间策略为租户默认值
     *
     * DELETE /admv1/spaces/{spaceId}/security-settings/{policyType}
     *
     * @param spaceId 空间 ID
     * @param policyType 策略类型：passwordPolicy | loginRiskPolicy | sessionPolicy
     * @return 更新后的空间安全设置
     */
    @DeleteMapping("/{spaceId}/security-settings/{policyType}")
    @Audited(
        type = AuditTypeEnum.DATA,
        action = AuditActionEnum.UPDATE,
        module = "空间安全设置",
        description = "恢复空间策略为租户默认值：空间ID #{#spaceId}，策略类型 #{#policyType}",
        targetType = "SpaceSecuritySettings",
        targetId = "#spaceId",
        riskLevel = RiskLevelEnum.MEDIUM
    )
    @RequiresPermission(value = ["tenant:space:update"])
    @Operation(
        summary = "恢复空间策略为租户默认值",
        description = "删除空间的自定义策略配置，恢复为继承租户基线。支持 passwordPolicy、loginRiskPolicy、sessionPolicy 三种策略类型。"
    )
    fun resetSpacePolicy(
        @Parameter(description = "空间 ID", required = true)
        @PathVariable
        spaceId: String,
        @Parameter(description = "策略类型（passwordPolicy | loginRiskPolicy | sessionPolicy）", required = true)
        @PathVariable
        policyType: String
    ): SpaceSecuritySettingsResp {
        logger.debug("恢复空间策略为租户默认值：spaceId={}, policyType={}", spaceId, policyType)

        return spaceSecuritySettingsService.resetSpacePolicy(requireSpaceInternalId(spaceId), policyType)
    }
}
