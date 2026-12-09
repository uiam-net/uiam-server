package net.uiam.metadata.identity.service

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.identity.domain.entity.IdentityTagBindingEntity
import net.uiam.metadata.identity.repository.IdentityTagBindingRepository
import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum
import net.uiam.metadata.taxonomy.domain.req.CreateTaxonomyTermReq
import net.uiam.metadata.taxonomy.repository.TaxonomyTermRepository
import net.uiam.metadata.taxonomy.service.IMetadataTaxonomyService

/**
 * 述人标签端点服务（分层存储宪法 2026-10-14 Wave 3/5 的 uiam-server 侧）：
 * 词条树复用统一分类树引擎（taxonomy=identity_tag，组=group/叶=tag），绑定落
 * identity_tag_bindings。行为以 unilibs-iam starter TCK 的 InMemoryClient 参考
 * 规格为准：bind 幂等、unbind 只撤活跃行、replaceBySource 桶内整组替换、
 * 未知词条 → 400。
 */
@Service
class IdentityTagAppService(
    private val taxonomyService: IMetadataTaxonomyService,
    private val termRepository: TaxonomyTermRepository,
    private val relationRepository: IdentityTagBindingRepository,
) {

    @Transactional
    fun createTerm(tenantId: Long, spaceId: Long, parentUuid: String?, name: String, category: String?, sort: Int?): String {
        if (category != null && category !in CATEGORY_WORDS) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "category 仅允许 $CATEGORY_WORDS")
        }
        if (category == "tag" && parentIdBlank(parentUuid)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "标签叶必须挂组（parent_uuid）")
        }
        val resp = taxonomyService.create(
            tenantId, spaceId, MetadataTaxonomyEnum.IDENTITY_TAG,
            CreateTaxonomyTermReq(parentUuid = parentUuid, name = name, category = category, sort = sort ?: 0),
        )
        return resp.uuid ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "词条创建成功但 uuid 缺失")
    }

    fun listTerms(tenantId: Long, spaceId: Long): List<IdentityTagTermView> {
        val entities = termRepository.listByScope(tenantId, spaceId, MetadataTaxonomyEnum.IDENTITY_TAG.code)
        val uuidById = entities.associate { it.id to it.uuid }
        return entities.map { entity ->
            IdentityTagTermView(
                id = entity.id ?: -1L,
                uuid = entity.uuid ?: "",
                name = entity.name ?: "",
                category = entity.category ?: "",
                parentUuid = entity.parentId?.let { uuidById[it] },
                sort = entity.sort ?: 0,
                status = entity.status ?: "ACTIVE",
            )
        }
    }

    fun resolveTermId(tenantId: Long, spaceId: Long, termUuid: String): Long? =
        termRepository.findByUuid(tenantId, spaceId, MetadataTaxonomyEnum.IDENTITY_TAG.code, termUuid)?.id

    @Transactional
    fun bind(tenantId: Long, spaceId: Long, identityId: Long, source: String, termIds: Collection<Long>) {
        for (termId in termIds) {
            requireTerm(tenantId, spaceId, termId)
            if (relationRepository.findActive(tenantId, spaceId, identityId, termId) == null) {
                relationRepository.insert(
                    IdentityTagBindingEntity(
                        tenantId = tenantId, spaceId = spaceId,
                        identityId = identityId, termId = termId, source = source,
                    ),
                )
            }
        }
    }

    @Transactional
    fun unbind(tenantId: Long, spaceId: Long, identityId: Long, termIds: Collection<Long>) {
        for (termId in termIds) {
            relationRepository.findActive(tenantId, spaceId, identityId, termId)
                ?.let { relationRepository.unbind(it.id!!) }
        }
    }

    @Transactional
    fun replaceBySource(tenantId: Long, spaceId: Long, identityId: Long, source: String, termIds: Collection<Long>) {
        for (termId in termIds) {
            requireTerm(tenantId, spaceId, termId)
        }
        relationRepository.listActiveBySource(tenantId, spaceId, identityId, source)
            .filter { it.termId !in termIds }
            .forEach { relationRepository.unbind(it.id!!) }
        bind(tenantId, spaceId, identityId, source, termIds)
    }

    fun listActiveBindings(tenantId: Long, spaceId: Long, identityId: Long): List<IdentityTagBindingView> =
        relationRepository.listActiveByIdentity(tenantId, spaceId, identityId)
            .map { it.toView() }

    fun listActiveBindingsByTerms(tenantId: Long, spaceId: Long, termIds: Collection<Long>): List<IdentityTagBindingView> =
        relationRepository.listActiveByTerms(tenantId, spaceId, termIds)
            .map { it.toView() }

    private fun requireTerm(tenantId: Long, spaceId: Long, termId: Long) {
        val term = termRepository.findById(tenantId, spaceId, termId)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "未知词条: $termId")
        if (term.taxonomy != MetadataTaxonomyEnum.IDENTITY_TAG.code) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "词条不属于 identity_tag 命名空间: $termId")
        }
    }

    private fun IdentityTagBindingEntity.toView() = IdentityTagBindingView(
        identityId = identityId ?: -1L,
        termId = termId ?: -1L,
        source = source ?: "",
        boundAt = boundAt,
    )

    private fun parentIdBlank(parentUuid: String?) = parentUuid == null || parentUuid.isBlank()

    data class IdentityTagTermView(
        val id: Long,
        val uuid: String,
        val name: String,
        val category: String,
        val parentUuid: String?,
        val sort: Int,
        val status: String,
    )

    data class IdentityTagBindingView(
        val identityId: Long,
        val termId: Long,
        val source: String,
        val boundAt: java.time.OffsetDateTime?,
    )

    companion object {
        private val CATEGORY_WORDS = setOf("group", "tag")
    }
}
