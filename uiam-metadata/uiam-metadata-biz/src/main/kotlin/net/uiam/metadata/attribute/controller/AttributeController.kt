package net.uiam.metadata.attribute.controller

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.core.context.RequestContext
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.metadata.attribute.domain.req.*
import net.uiam.metadata.attribute.domain.resp.AttributeOptionResp
import net.uiam.metadata.attribute.domain.resp.AttributeResp
import net.uiam.metadata.attribute.domain.resp.AttributeRolePermissionResp
import net.uiam.metadata.attribute.domain.resp.AttributeValueTypeItemResp
import net.uiam.metadata.attribute.service.IAttributeService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 扩展属性管理 Controller（字段定义 / 选项 / 角色访问权限）
 *
 * 薄层：仅做上下文绑定（tenant/space）与参数校验（@Valid），
 * 业务全部委派 IAttributeService。
 * 所有端点要求 space 上下文（X-Space-Id 由 SpaceContextFilter 绑定），
 * 缺失 → INVALID_PARAMETER。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Tag(name = "🧩 扩展属性", description = "扩展属性定义、选项与角色访问权限管理")
@RestController
class AttributeController(
    private val attributeService: IAttributeService,
    private val objectMapper: tools.jackson.databind.ObjectMapper,
    private val validator: jakarta.validation.Validator
) {

    /**
     * PATCH 请求体三态解码（REST 标准 R2 §六：PATCH = merge-patch）：
     * convertValue（缺失字段 = 不改）+ 手动触发 jakarta 校验（等价 @Valid）。
     */
    private fun <T : Any> decodePatch(patch: tools.jackson.databind.JsonNode, type: Class<T>): T {
        val req = try {
            objectMapper.convertValue(patch, type)
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "PATCH 请求体不合法: ${e.message}")
        }
        val violations = validator.validate(req)
        throwError(
            should = violations.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "PATCH 请求体校验失败: " + violations.joinToString("; ") { "${it.propertyPath}: ${it.message}" }
        )
        return req
    }

    // ============================ 字段定义 ============================

    @Operation(summary = "创建扩展属性")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/admv1/attributes")
    @RequiresPermission(value = ["tenant:attribute:create"])
    fun create(@Valid @RequestBody req: CreateAttributeReq): AttributeResp {
        val (tenantId, spaceId) = scope()
        return attributeService.create(tenantId, spaceId, req)
    }

    @Operation(
        summary = "分页查询扩展属性",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
                "pageNum/pageSize/keyword/category 为兼容旧参数，与标准参数合并而非互斥。" +
                "默认排序 sort_order asc（空间级资源，scope 基线不可经 filter 表达）"
    )
    @GetMapping("/admv1/attributes")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) category: String?
    ): PageResult<AttributeResp> {
        val (tenantId, spaceId) = scope()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                category?.takeIf { it.isNotBlank() }?.let { "category==$it" }
            )
        )
        return attributeService.listByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            filter = effectiveFilter,
            q = q ?: keyword,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
    }

    @Operation(summary = "字段值类型字典")
    @GetMapping("/admv1/attributes/value-types")
    fun valueTypes(): PageResult<AttributeValueTypeItemResp> {
        scope()
        return AttributeValueTypeEnum.entries.map {
            AttributeValueTypeItemResp(
                code = it.code,
                optionBased = it.isOptionBased
            )
        }.toPageAll()
    }

    @Operation(summary = "字段详情（含选项）")
    @GetMapping("/admv1/attributes/{uuid}")
    fun getByUuid(@PathVariable uuid: String): AttributeResp {
        val (tenantId, spaceId) = scope()
        return attributeService.getByUuid(tenantId, spaceId, uuid)
    }

    @Operation(
        summary = "部分更新字段（patch 语义，不可变字段校验在服务层）",
        description = "merge-patch：缺失字段不改；本资源无可置空字段，显式 null → 400"
    )
    @PatchMapping("/admv1/attributes/{uuid}")
    @RequiresPermission(value = ["tenant:attribute:update"])
    fun update(@PathVariable uuid: String, @RequestBody patch: tools.jackson.databind.JsonNode): AttributeResp {
        val (tenantId, spaceId) = scope()
        val req = decodePatch(patch, UpdateAttributeReq::class.java)
        val explicitNulls = tech.zhenbei.unilibs.common.util.json.MergePatches.explicitNullFields(patch)
        throwError(
            should = explicitNulls.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "本资源无可置空字段，PATCH 显式 null 不支持: $explicitNulls"
        )
        return attributeService.update(tenantId, spaceId, uuid, req)
    }

    @Operation(summary = "删除字段（软删并级联清理字段值、选项与角色权限覆盖）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/attributes/{uuid}")
    @RequiresPermission(value = ["tenant:attribute:delete"])
    fun delete(@PathVariable uuid: String) {
        val (tenantId, spaceId) = scope()
        attributeService.delete(tenantId, spaceId, uuid)
    }

    @Operation(summary = "字段全量排序")
    @PutMapping("/admv1/attributes/sort")
    @RequiresPermission(value = ["tenant:attribute:sort"])
    fun sort(@Valid @RequestBody req: ReorderAttributesReq): PageResult<AttributeResp> {
        val (tenantId, spaceId) = scope()
        attributeService.reorder(tenantId, spaceId, req.fieldUuids)
        // 排序后按新顺序返回全量字段（DETAIL 等价列表）
        return (attributeService.list(tenantId, spaceId, null, null, 1, Long.MAX_VALUE).data).toPageAll()
    }

    // ============================ 选项管理 ============================

    @Operation(summary = "创建字段选项")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/admv1/attributes/{uuid}/options")
    @RequiresPermission(value = ["tenant:attribute:create"])
    fun createOption(
        @PathVariable uuid: String,
        @Valid @RequestBody req: CreateOptionReq
    ): AttributeOptionResp {
        val (tenantId, spaceId) = scope()
        return attributeService.createOption(tenantId, spaceId, uuid, req)
    }

    @Operation(
        summary = "更新字段选项（patch 语义）",
        description = "merge-patch：缺失字段不改；显式 \"color\": null = 清除颜色；其余字段显式 null → 400"
    )
    @PatchMapping("/admv1/attribute-options/{uuid}")
    @RequiresPermission(value = ["tenant:attribute:update"])
    fun updateOption(
        @PathVariable uuid: String,
        @RequestBody patch: tools.jackson.databind.JsonNode
    ): AttributeOptionResp {
        val (tenantId, spaceId) = scope()
        val req = decodePatch(patch, UpdateOptionReq::class.java)
        val explicitNulls = tech.zhenbei.unilibs.common.util.json.MergePatches.explicitNullFields(patch)
        val unsupported = explicitNulls - "color"
        throwError(
            should = unsupported.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "字段不支持置空（仅 color 可置空）: $unsupported"
        )
        return attributeService.updateOption(tenantId, spaceId, uuid, req, clearColor = "color" in explicitNulls)
    }

    @Operation(summary = "删除字段选项（软删，已存值保留可读）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/attribute-options/{uuid}")
    @RequiresPermission(value = ["tenant:attribute:delete"])
    fun deleteOption(@PathVariable uuid: String) {
        val (tenantId, spaceId) = scope()
        attributeService.deleteOption(tenantId, spaceId, uuid)
    }

    // ============================ 角色访问权限 ============================

    @Operation(summary = "设置角色字段权限覆盖（roleUuid 寻址，角色需存在于当前租户）")
    @PutMapping("/admv1/attributes/{uuid}/permissions/{roleUuid}")
    @RequiresPermission(value = ["tenant:attribute:update"])
    fun upsertRolePermission(
        @PathVariable uuid: String,
        @PathVariable roleUuid: String,
        @Valid @RequestBody req: RolePermissionUpsertReq
    ): Map<String, Any> {
        val (tenantId, spaceId) = scope()
        attributeService.upsertRolePermission(tenantId, spaceId, uuid, roleUuid, req.visible, req.editable)
        return mapOf("success" to true)
    }

    @Operation(summary = "删除角色字段权限覆盖（恢复继承字段默认）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/attributes/{uuid}/permissions/{roleUuid}")
    @RequiresPermission(value = ["tenant:attribute:delete"])
    fun deleteRolePermission(
        @PathVariable uuid: String,
        @PathVariable roleUuid: String
    ) {
        val (tenantId, spaceId) = scope()
        attributeService.deleteRolePermission(tenantId, spaceId, uuid, roleUuid)
    }

    @Operation(summary = "查询字段的角色权限覆盖列表（role_uuid 寻址）")
    @GetMapping("/admv1/attributes/{uuid}/permissions")
    fun listRolePermissions(@PathVariable uuid: String): PageResult<AttributeRolePermissionResp> {
        val (tenantId, spaceId) = scope()
        return (attributeService.listRolePermissions(tenantId, spaceId, uuid)).toPageAll()
    }

    // ============================ 上下文 ============================

    /**
     * 租户/空间上下文绑定：tenant 必须在上下文中（SpaceContextFilter），
     * space 缺失即拒绝（扩展属性是空间级资源）。
     */
    private fun scope(): Pair<Long, Long> {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少空间上下文")
        return tenantId to spaceId
    }
}
