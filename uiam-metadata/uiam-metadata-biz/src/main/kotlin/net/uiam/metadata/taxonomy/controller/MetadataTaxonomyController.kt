package net.uiam.metadata.taxonomy.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum
import net.uiam.metadata.taxonomy.domain.req.CreateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.req.TaxonomyTermQuery
import net.uiam.metadata.taxonomy.domain.req.UpdateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.resp.TaxonomyTermResp
import net.uiam.metadata.taxonomy.service.IMetadataTaxonomyService

/**
 * 统一分类树引擎 Controller（/admv1/metadata/taxonomy-terms?taxonomy=X）
 *
 * 薄层：仅做上下文绑定（tenant/space）与 taxonomy 参数解析，
 * 业务全部委派 IMetadataTaxonomyService。
 * 所有端点要求 space 上下文（X-Space-Id 由 SpaceContextFilter 绑定），缺失 → INVALID_PARAMETER。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Tag(name = "🗂️ 字典词条", description = "统一分类树引擎：按 taxonomy 参数化的词条树管理")
@RestController
class MetadataTaxonomyController(
    private val taxonomyService: IMetadataTaxonomyService,
    private val objectMapper: tools.jackson.databind.ObjectMapper,
    private val validator: jakarta.validation.Validator
) {

    @Operation(summary = "创建词条")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/admv1/metadata/taxonomy-terms")
    @RequiresPermission(value = ["tenant:taxonomy_term:create"])
    fun create(
        @RequestParam taxonomy: String,
        @Valid @RequestBody req: CreateTaxonomyTermReq
    ): TaxonomyTermResp {
        val (tenantId, spaceId) = scope()
        return taxonomyService.create(tenantId, spaceId, resolveTaxonomy(taxonomy), req)
    }

    @Operation(summary = "整棵词条树（嵌套，不分页）")
    @GetMapping("/admv1/metadata/taxonomy-terms")
    fun tree(@RequestParam taxonomy: String): PageResult<TaxonomyTermResp> {
        val (tenantId, spaceId) = scope()
        return (taxonomyService.tree(tenantId, spaceId, resolveTaxonomy(taxonomy))).toPageAll()
    }

    @Operation(summary = "词条详情")
    @GetMapping("/admv1/metadata/taxonomy-terms/{uuid}")
    fun getByUuid(
        @RequestParam taxonomy: String,
        @PathVariable uuid: String
    ): TaxonomyTermResp {
        val (tenantId, spaceId) = scope()
        return taxonomyService.getByUuid(tenantId, spaceId, resolveTaxonomy(taxonomy), uuid)
    }

    @Operation(summary = "更新词条（改名/描述/排序；parent_uuid 变更 = 移动）")
    @PatchMapping("/admv1/metadata/taxonomy-terms/{uuid}")
    @RequiresPermission(value = ["tenant:taxonomy_term:update"])
    fun update(
        @RequestParam taxonomy: String,
        @PathVariable uuid: String,
        @RequestBody patch: tools.jackson.databind.JsonNode
    ): TaxonomyTermResp {
        val (tenantId, spaceId) = scope()
        val req = objectMapper.convertValue(patch, UpdateTaxonomyTermReq::class.java)
        val violations = validator.validate(req)
        throwError(
            should = violations.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "PATCH 请求体校验失败: " + violations.joinToString("; ") { "${it.propertyPath}: ${it.message}" }
        )
        // merge-patch 三态：parentUuid 资源已约定空串 = 置为根（自定义置空语义），
        // 显式 null 视为不改；其余字段显式 null → 400（name 为必填非空字段）
        val unsupported = tech.zhenbei.unilibs.common.util.json.MergePatches.explicitNullFields(patch) - "parent_uuid"
        throwError(
            should = unsupported.isNotEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "字段不支持置空: $unsupported"
        )
        return taxonomyService.update(tenantId, spaceId, resolveTaxonomy(taxonomy), uuid, req)
    }

    @Operation(summary = "删除词条（有子词条拒绝；策略可否决）")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/admv1/metadata/taxonomy-terms/{uuid}")
    @RequiresPermission(value = ["tenant:taxonomy_term:delete"])
    fun delete(
        @RequestParam taxonomy: String,
        @PathVariable uuid: String
    ): Map<String, Any> {
        val (tenantId, spaceId) = scope()
        taxonomyService.delete(tenantId, spaceId, resolveTaxonomy(taxonomy), uuid)
        return mapOf("success" to true)
    }

    // ============================ 上下文 ============================

    private fun resolveTaxonomy(taxonomy: String): MetadataTaxonomyEnum {
        return MetadataTaxonomyEnum.fromCode(taxonomy)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "未知的 taxonomy：%s", taxonomy)
    }

    private fun scope(): Pair<Long, Long> {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少空间上下文")
        return tenantId to spaceId
    }
}
