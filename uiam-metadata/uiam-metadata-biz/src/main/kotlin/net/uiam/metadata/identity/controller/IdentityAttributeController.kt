package net.uiam.metadata.identity.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.metadata.identity.service.IdentityAttributeAppService

/**
 * 述人属性端点（分层存储宪法 Wave 4 后半）：starter UiamPersonAttributeClient
 * 通道面。schema = 空间属性体系（LABEL 排除）；值袋 = identity_attribute_values。
 */
@Tag(name = "👤 述人属性", description = "身份维属性值袋（identity 契约服务端）")
@RestController
class IdentityAttributeController(
    private val identityAttributeService: IdentityAttributeAppService,
) {

    @Operation(summary = "字段 schema 清单（LABEL 排除）")
    @GetMapping("/admv1/identities/attributes/fields")
    fun listFields(): List<IdentityAttributeAppService.IdentityFieldView> {
        val (tenantId, spaceId) = scope()
        return identityAttributeService.listFields(tenantId, spaceId)
    }

    @Operation(summary = "某身份当前值（field_uuid → 公共形态值）")
    @GetMapping("/admv1/identities/attributes/values")
    fun values(@RequestParam("identity_id") identityId: Long): Map<String, Any?> {
        val (tenantId, spaceId) = scope()
        return identityAttributeService.values(tenantId, spaceId, identityId)
    }

    @Operation(summary = "给定字段替换（缺省不动；null/空列表清空；先全量校验后落袋）")
    @PostMapping("/admv1/identities/attributes/values")
    @RequiresPermission(value = ["tenant:identity_attribute:write"])
    fun replaceValues(@RequestBody req: ReplaceValuesReq) {
        val (tenantId, spaceId) = scope()
        identityAttributeService.replaceValues(tenantId, spaceId, req.identity_id, req.values)
    }

    private fun scope(): Pair<Long, Long> = RequestContext.requireTenantId() to RequestContext.requireSpaceId()

    data class ReplaceValuesReq(val identity_id: Long, val values: Map<String, Any?>)
}
