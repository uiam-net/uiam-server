package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import io.swagger.v3.oas.annotations.Parameter
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.annotation.Audited
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.CreateAbacPolicyReq
import net.uiam.authz.domain.req.UpdateAbacPolicyReq
import net.uiam.authz.domain.resp.AbacPolicyResp
import net.uiam.authz.service.IAbacPolicyService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理端 - ABAC 策略管理 Controller（多模型权限系统）
 *
 * 路径前缀：/admv1/abac-policies
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Tag(name = "🎯 ABAC 属性策略", description = "基于属性的授权策略 CRUD 与条件校验")
@RestController("abacPolicyController")
@RequestMapping("/admv1/abac-policies")
class AbacPolicyController(
    private val abacPolicyService: IAbacPolicyService,
) {

    @Operation(summary = "创建策略（有 X-Space-Id 为空间策略，否则租户全局）")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @Audited(module = "ABAC策略", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun create(@Valid @RequestBody req: CreateAbacPolicyReq): AbacPolicyResp {
        return abacPolicyService.create(req)
    }

    @Operation(
        summary = "策略分页",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "space_uuid 为作用域筛选（uuid）；effect/enabled 旧参数合并为 filter"
    )
    @GetMapping
    @Audited(module = "ABAC策略", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @Parameter(description = "作用域筛选（空间 uuid）") @RequestParam(name = "space_uuid", required = false) spaceUuid: String?,
        @Parameter(description = "旧参数：效果（合并入 filter）") @RequestParam(required = false) effect: String?,
        @Parameter(description = "旧参数：启用（合并入 filter）") @RequestParam(required = false) enabled: Boolean?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<AbacPolicyResp> {
        // legacy 参数合并（§五）：effect/enabled → filter（旧调用平滑过渡）
        val legacyFilter = listOfNotNull(
            effect?.takeIf { it.isNotBlank() }?.let { "effect==$it" },
            enabled?.let { "enabled==true" },
        ).joinToString(";")
        return abacPolicyService.list(
            spaceUuid = spaceUuid,
            filter = listOfNotNull(filter, legacyFilter.takeIf { it.isNotBlank() }).joinToString(";"),
            q = q,
            sort = sort,
            pageNum = page,
            pageSize = size,
        )
    }

    @Operation(summary = "按 uuid 查策略")
    @GetMapping("/{uuid}")
    @Audited(module = "ABAC策略", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): AbacPolicyResp {
        return abacPolicyService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ABAC_POLICY_NOT_FOUND, "ABAC 策略不存在: $uuid")
    }

    @Operation(summary = "更新策略")
    @PutMapping("/{uuid}")
    @Audited(module = "ABAC策略", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: UpdateAbacPolicyReq): AbacPolicyResp {
        return abacPolicyService.update(uuid, req)
    }

    @Operation(summary = "删除策略（软删）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{uuid}")
    @Audited(module = "ABAC策略", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun delete(@PathVariable uuid: String) {
        abacPolicyService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ABAC_POLICY_NOT_FOUND, "ABAC 策略不存在: $uuid")
        abacPolicyService.delete(uuid)
    }

    @Operation(summary = "条件表达式校验（不落库）")
    @PostMapping("/{uuid}/validation")
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun validate(
        @PathVariable uuid: String,
        @RequestBody condition: Map<String, String>,
    ): Map<String, Any> {
        val errors = abacPolicyService.validateCondition(condition["condition"] ?: "")
        return mapOf(
            "valid" to errors.isEmpty(),
            "errors" to errors,
        )
    }
}
