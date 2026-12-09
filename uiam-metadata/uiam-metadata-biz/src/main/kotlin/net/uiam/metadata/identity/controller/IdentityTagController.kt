package net.uiam.metadata.identity.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.metadata.identity.service.IdentityTagAppService

/**
 * 述人标签端点（分层存储宪法 2026-10-14 Wave 3/5）：unilibs-iam starter 的
 * UiamIdentityTagClient 通道面（S2S bearer + X-Tenant-Code + X-Space-Id），
 * 行为以 starter TCK 的 InMemoryClient 参考规格为准。无 @RequiresPermission
 * ——机器通道（同 /admv1/users/by-external-id 先例），租户/空间上下文必带。
 */
@Tag(name = "👤 述人标签", description = "身份×标签词条绑定（identity 契约服务端）")
@RestController
class IdentityTagController(
    private val identityTagService: IdentityTagAppService,
) {

    @Operation(summary = "建词条（组=group/叶=tag；叶必须挂组）")
    @PostMapping("/admv1/identities/tags/terms")
    @RequiresPermission(value = ["tenant:identity_tag:manage"])
    fun createTerm(@RequestBody req: CreateTermReq): TermCreatedResp {
        val (tenantId, spaceId) = scope()
        val uuid = identityTagService.createTerm(tenantId, spaceId, req.parent_uuid, req.name, req.category, req.sort)
        val termId = identityTagService.resolveTermId(tenantId, spaceId, uuid)
        return TermCreatedResp(uuid = uuid, term_id = termId)
    }

    @Operation(summary = "词条清单（拉平，含内部 id——绑定 join 键）")
    @GetMapping("/admv1/identities/tags/terms")
    fun listTerms(): List<IdentityTagAppService.IdentityTagTermView> {
        val (tenantId, spaceId) = scope()
        return identityTagService.listTerms(tenantId, spaceId)
    }

    @Operation(summary = "词条 uuid → 内部 id")
    @GetMapping("/admv1/identities/tags/terms/{termUuid}/id")
    fun resolveTermId(@PathVariable termUuid: String): TermIdResp {
        val (tenantId, spaceId) = scope()
        val termId = identityTagService.resolveTermId(tenantId, spaceId, termUuid)
            ?: return TermIdResp(term_id = null)
        return TermIdResp(term_id = termId)
    }

    @Operation(summary = "绑定（幂等；未知词条 400）")
    @PostMapping("/admv1/identities/tags/bindings")
    @RequiresPermission(value = ["tenant:identity_tag:bind"])
    fun bind(@RequestBody req: BindingReq) {
        val (tenantId, spaceId) = scope()
        identityTagService.bind(tenantId, spaceId, req.identity_id, req.source, req.term_ids)
    }

    @Operation(summary = "解绑（只撤活跃行）")
    @PostMapping("/admv1/identities/tags/bindings/unbind")
    @RequiresPermission(value = ["tenant:identity_tag:bind"])
    fun unbind(@RequestBody req: UnbindReq) {
        val (tenantId, spaceId) = scope()
        identityTagService.unbind(tenantId, spaceId, req.identity_id, req.term_ids)
    }

    @Operation(summary = "按来源桶整组替换（桶内不在集合的撤、缺失的补）")
    @PostMapping("/admv1/identities/tags/bindings/replace-by-source")
    @RequiresPermission(value = ["tenant:identity_tag:bind"])
    fun replaceBySource(@RequestBody req: BindingReq) {
        val (tenantId, spaceId) = scope()
        identityTagService.replaceBySource(tenantId, spaceId, req.identity_id, req.source, req.term_ids)
    }

    @Operation(summary = "某身份当前活跃绑定")
    @GetMapping("/admv1/identities/tags/bindings")
    fun listActiveBindings(@RequestParam("identity_id") identityId: Long): List<IdentityTagAppService.IdentityTagBindingView> {
        val (tenantId, spaceId) = scope()
        return identityTagService.listActiveBindings(tenantId, spaceId, identityId)
    }

    @Operation(summary = "按词条集合批量取活跃绑定（读模型同步）")
    @GetMapping("/admv1/identities/tags/bindings/by-terms")
    fun listActiveBindingsByTerms(@RequestParam("term_ids") termIds: String): List<IdentityTagAppService.IdentityTagBindingView> {
        val (tenantId, spaceId) = scope()
        val ids = termIds.split(',').mapNotNull { it.trim().toLongOrNull() }
        return identityTagService.listActiveBindingsByTerms(tenantId, spaceId, ids)
    }

    private fun scope(): Pair<Long, Long> = RequestContext.requireTenantId() to RequestContext.requireSpaceId()

    data class CreateTermReq(val parent_uuid: String?, val name: String, val category: String?, val sort: Int?)
    data class TermCreatedResp(val uuid: String, val term_id: Long?)
    data class TermIdResp(val term_id: Long?)
    data class BindingReq(val identity_id: Long, val source: String, val term_ids: List<Long>)
    data class UnbindReq(val identity_id: Long, val term_ids: List<Long>)
}
