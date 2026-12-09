package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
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
import net.uiam.authz.domain.req.CreateRoleConflictReq
import net.uiam.authz.domain.req.UpdateRoleConflictReq
import net.uiam.authz.domain.resp.RoleConflictResp
import net.uiam.authz.service.impl.RoleConflictService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理端 - 角色互斥约束 Controller（RBAC2 SoD）
 *
 * 路径前缀：/admv1/role-conflicts
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Tag(name = "⚖️ 角色互斥约束", description = "RBAC2 职责分离：SSD 分配互斥 / DSD 激活互斥")
@RestController("roleConflictController")
@RequestMapping("/admv1/role-conflicts")
class RoleConflictController(
    private val roleConflictService: RoleConflictService,
) {

    @Operation(summary = "创建互斥约束（SSD=分配时拒绝；DSD=激活时保留 level 高者）")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @Audited(module = "角色互斥", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun create(@Valid @RequestBody req: CreateRoleConflictReq): RoleConflictResp {
        return roleConflictService.create(req)
    }

    @Operation(
        summary = "互斥约束分页",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "conflictType/enabled 旧参数合并为 filter"
    )
    @GetMapping
    @Audited(module = "角色互斥", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) conflictType: String?,
        @RequestParam(required = false) enabled: Boolean?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<RoleConflictResp> {
        // legacy 参数合并（§五）：conflictType/enabled → filter
        val legacyFilter = listOfNotNull(
            conflictType?.takeIf { it.isNotBlank() }?.let { "conflict_type==$it" },
            enabled?.let { "enabled==true" },
        ).joinToString(";")
        return roleConflictService.list(
            filter = listOfNotNull(filter, legacyFilter.takeIf { it.isNotBlank() }).joinToString(";"),
            q = q,
            sort = sort,
            pageNum = page,
            pageSize = size,
        )
    }

    @Operation(summary = "按 uuid 查互斥约束")
    @GetMapping("/{uuid}")
    @Audited(module = "角色互斥", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): RoleConflictResp {
        return roleConflictService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_NOT_FOUND, "角色互斥约束不存在: $uuid")
    }

    @Operation(summary = "更新互斥约束（类型/说明/启用；角色对不可改）")
    @PutMapping("/{uuid}")
    @Audited(module = "角色互斥", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: UpdateRoleConflictReq): RoleConflictResp {
        return roleConflictService.update(uuid, req)
    }

    @Operation(summary = "删除互斥约束（硬删）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{uuid}")
    @Audited(module = "角色互斥", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun delete(@PathVariable uuid: String) {
        roleConflictService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_NOT_FOUND, "角色互斥约束不存在: $uuid")
        roleConflictService.delete(uuid)
    }
}
