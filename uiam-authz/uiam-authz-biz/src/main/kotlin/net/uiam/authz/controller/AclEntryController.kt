package net.uiam.authz.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.Parameter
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
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.authz.domain.req.CreateAclEntryReq
import net.uiam.authz.domain.req.UpdateAclEntryReq
import net.uiam.authz.domain.resp.AclEntryResp
import net.uiam.authz.service.IAclEntryService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 管理端 - ACL 资源授权条目管理 Controller（多模型权限系统）
 *
 * 路径前缀：/admv1/acl-entries
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Tag(name = "📎 ACL 资源授权", description = "资源级主体直接授权 CRUD")
@RestController("aclEntryController")
@RequestMapping("/admv1/acl-entries")
class AclEntryController(
    private val aclEntryService: IAclEntryService,
) {

    @Operation(summary = "创建条目（主体传 uuid；有 X-Space-Id 为空间级，否则租户全局）")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping
    @Audited(module = "ACL授权", action = AuditActionEnum.CREATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun create(@Valid @RequestBody req: CreateAclEntryReq): AclEntryResp {
        return aclEntryService.create(req)
    }

    @Operation(
        summary = "条目分页",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "space_uuid 为作用域筛选（uuid）；resourceType/subjectType 旧参数合并为 filter"
    )
    @GetMapping
    @Audited(module = "ACL授权", action = AuditActionEnum.READ)
    fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @Parameter(description = "作用域筛选（空间 uuid）") @RequestParam(name = "space_uuid", required = false) spaceUuid: String?,
        @RequestParam(required = false) resourceType: String?,
        @RequestParam(required = false) subjectType: String?,
        @RequestParam(defaultValue = "1") page: Long,
        @RequestParam(defaultValue = "20") size: Long,
    ): PageResult<AclEntryResp> {
        // legacy 参数合并（§五）：resourceType/subjectType → filter
        val legacyFilter = listOfNotNull(
            resourceType?.takeIf { it.isNotBlank() }?.let { "resource_type==$it" },
            subjectType?.takeIf { it.isNotBlank() }?.let { "subject_type==$it" },
        ).joinToString(";")
        return aclEntryService.list(
            spaceUuid = spaceUuid,
            filter = listOfNotNull(filter, legacyFilter.takeIf { it.isNotBlank() }).joinToString(";"),
            q = q,
            sort = sort,
            pageNum = page,
            pageSize = size,
        )
    }

    @Operation(summary = "按 uuid 查条目")
    @GetMapping("/{uuid}")
    @Audited(module = "ACL授权", action = AuditActionEnum.READ)
    fun get(@PathVariable uuid: String): AclEntryResp {
        return aclEntryService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ACL_ENTRY_NOT_FOUND, "ACL 条目不存在: $uuid")
    }

    @Operation(summary = "更新条目（动作/效果/过期）")
    @PutMapping("/{uuid}")
    @Audited(module = "ACL授权", action = AuditActionEnum.UPDATE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun update(@PathVariable uuid: String, @Valid @RequestBody req: UpdateAclEntryReq): AclEntryResp {
        return aclEntryService.update(uuid, req)
    }

    @Operation(summary = "删除条目（软删）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/{uuid}")
    @Audited(module = "ACL授权", action = AuditActionEnum.DELETE)
    @RequiresPermission(value = ["system:permission:manage", "tenant:permission:manage"], requireAll = false)
    fun delete(@PathVariable uuid: String) {
        aclEntryService.getByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ACL_ENTRY_NOT_FOUND, "ACL 条目不存在: $uuid")
        aclEntryService.delete(uuid)
    }
}
