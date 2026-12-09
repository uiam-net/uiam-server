package net.uiam.metadata.taxonomy.service

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.taxonomy.domain.entity.TaxonomyTermEntity
import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum
import net.uiam.metadata.taxonomy.domain.req.CreateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.req.TaxonomyTermQuery
import net.uiam.metadata.taxonomy.domain.req.UpdateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.resp.TaxonomyTermResp
import net.uiam.metadata.taxonomy.repository.TaxonomyTermRepository

/**
 * 统一分类树引擎服务实现
 *
 * 树规则（引擎内建）：
 * - 父必须存在且同租户 + 同空间 + 同 taxonomy（仓储条件基线保证）
 * - 移动节点：沿父链上溯做环检测；子树高度 + 新父深度不得超过 [IMetadataTaxonomyService.MAX_DEPTH]
 * - 删除：存在子词条拒绝；删除前调用匹配 taxonomy 的策略钩子（抛异常即否决）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Service
@Transactional
class MetadataTaxonomyServiceImpl(
    private val repository: TaxonomyTermRepository,
    private val policies: List<MetadataTaxonomyPolicy>
) : IMetadataTaxonomyService {

    override fun create(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        req: CreateTaxonomyTermReq
    ): TaxonomyTermResp {
        val parent = req.parentUuid?.takeIf { it.isNotBlank() }?.let { parentUuid ->
            resolveParent(tenantId, spaceId, taxonomy, parentUuid)
        }
        if (parent != null) {
            val parentDepth = depthOf(tenantId, spaceId, parent)
            throwError(
                should = parentDepth + 1 > MAX_DEPTH,
                errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                "树深度超过上限 %d", MAX_DEPTH
            )
        }

        val entity = TaxonomyTermEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            taxonomy = taxonomy.code,
            category = req.category?.takeIf { it.isNotBlank() },
            parentId = parent?.id,
            name = req.name,
            description = req.description?.takeIf { it.isNotBlank() },
            status = "ACTIVE",
            sort = req.sort ?: 0
        )
        repository.insert(entity)
        return toResp(entity)
    }

    override fun getByUuid(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String
    ): TaxonomyTermResp {
        return toResp(requireTerm(tenantId, spaceId, taxonomy, termUuid))
    }

    override fun tree(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum
    ): List<TaxonomyTermResp> {
        val all = repository.listByScope(tenantId, spaceId, taxonomy.code)
        return buildTree(all)
    }

    override fun list(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        query: TaxonomyTermQuery
    ): List<TaxonomyTermResp> {
        val all = repository.listByScope(tenantId, spaceId, taxonomy.code)
        var terms = all

        query.parentUuid?.takeIf { it.isNotBlank() }?.let { parentUuid ->
            val parent = requireTerm(tenantId, spaceId, taxonomy, parentUuid)
            terms = terms.filter { it.parentId == parent.id }
        }
        query.category?.takeIf { it.isNotBlank() }?.let { category ->
            terms = terms.filter { it.category == category }
        }
        query.q?.trim()?.takeIf { it.isNotEmpty() }?.let { keyword ->
            val lower = keyword.lowercase()
            terms = terms.filter {
                it.name?.lowercase()?.contains(lower) == true ||
                    it.description?.lowercase()?.contains(lower) == true
            }
        }
        // parentUuid 从全量列表的 id->uuid 映射解析（含被过滤掉的父节点）
        val uuidById = all.mapNotNull { entity -> entity.id?.let { it to entity.uuid } }.toMap()
        return terms.map { toResp(it, uuidById[it.parentId]) }
    }

    override fun update(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String,
        req: UpdateTaxonomyTermReq
    ): TaxonomyTermResp {
        val entity = requireTerm(tenantId, spaceId, taxonomy, termUuid)

        // 移动语义：null = 不移动；空串 = 移到根；非空且异于现值 = 移到该父下
        val targetParentUuid = req.parentUuid
        if (targetParentUuid != null) {
            val currentParentId = entity.parentId
            val newParent: TaxonomyTermEntity? = if (targetParentUuid.isBlank()) {
                null
            } else {
                resolveParent(tenantId, spaceId, taxonomy, targetParentUuid)
            }
            if (newParent?.id != currentParentId) {
                if (newParent != null) {
                    val movingId = entity.id
                        ?: throwError(ErrorCodeEnum.TAXONOMY_TERM_NOT_FOUND, "词条不存在")
                    throwError(
                        should = newParent.id == movingId,
                        errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                        "不能以自身为父词条"
                    )
                    assertNoCycle(tenantId, spaceId, newParent, movingId)
                    val subtreeHeight = subtreeHeight(tenantId, spaceId, entity)
                    val newParentDepth = depthOf(tenantId, spaceId, newParent)
                    throwError(
                        should = newParentDepth + subtreeHeight > MAX_DEPTH,
                        errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                        "移动后树深度超过上限 %d", MAX_DEPTH
                    )
                }
                entity.parentId = newParent?.id
            }
        }

        val reqCategory = req.category
        entity.category = when {
            reqCategory == null -> entity.category
            reqCategory.isBlank() -> null
            else -> reqCategory
        }
        entity.name = req.name
        entity.description = req.description?.takeIf { it.isNotBlank() }
        req.sort?.let { entity.sort = it }
        entity.updatedAt = java.time.OffsetDateTime.now()
        repository.update(entity)
        return toResp(entity)
    }

    override fun delete(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String
    ): Boolean {
        val entity = requireTerm(tenantId, spaceId, taxonomy, termUuid)
        val termId = entity.id
            ?: throwError(ErrorCodeEnum.TAXONOMY_TERM_NOT_FOUND, "词条不存在")

        throwError(
            should = repository.existsByParentId(tenantId, spaceId, taxonomy.code, termId),
            errorCode = ErrorCodeEnum.TAXONOMY_TERM_HAS_CHILDREN
        )

        policies.filter { it.taxonomy == taxonomy }.forEach { policy ->
            policy.onDelete(tenantId, spaceId, termId)
        }

        return repository.deleteById(tenantId, spaceId, termId) > 0
    }

    override fun assertReference(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        category: String?,
        termUuid: String?
    ) {
        if (termUuid.isNullOrBlank()) {
            return
        }
        val term = requireTerm(tenantId, spaceId, taxonomy, termUuid)
        if (!category.isNullOrBlank() && term.category != category) {
            throwError(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID, "词条子类型与引用方期望不匹配")
        }
    }

    // ================================ Private Helpers ================================

    private fun requireTerm(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        termUuid: String
    ): TaxonomyTermEntity {
        return repository.findByUuid(tenantId, spaceId, taxonomy.code, termUuid)
            ?: throwError(ErrorCodeEnum.TAXONOMY_TERM_NOT_FOUND, "词条不存在")
    }

    private fun resolveParent(
        tenantId: Long,
        spaceId: Long,
        taxonomy: MetadataTaxonomyEnum,
        parentUuid: String
    ): TaxonomyTermEntity {
        return repository.findByUuid(tenantId, spaceId, taxonomy.code, parentUuid)
            ?: throwError(
                ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                "父词条不存在或不属于当前空间"
            )
    }

    /**
     * 从该节点沿父链上溯到根的深度（根 = 1）。
     */
    private fun depthOf(tenantId: Long, spaceId: Long, term: TaxonomyTermEntity): Int {
        var depth = 1
        var current = term
        while (current.parentId != null) {
            val parent = repository.findById(tenantId, spaceId, current.parentId!!)
                ?: throwError(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID, "父词条链断裂")
            depth++
            if (depth > MAX_DEPTH * 2) {
                throwError(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID, "父词条链异常，疑似成环")
            }
            current = parent
        }
        return depth
    }

    /**
     * 以该节点为根的子树高度（叶子 = 1）。一次性取回命名空间全量词条后内存计算。
     */
    private fun subtreeHeight(tenantId: Long, spaceId: Long, term: TaxonomyTermEntity): Int {
        val byParent = repository.listByScope(tenantId, spaceId, requireNotNull(term.taxonomy))
            .groupBy { it.parentId }
        var height = 1
        var level = listOfNotNull(term.id)
        while (level.isNotEmpty()) {
            val next = level.flatMap { id -> byParent[id].orEmpty().mapNotNull { it.id } }
            if (next.isEmpty()) break
            height++
            throwError(
                should = height > MAX_DEPTH,
                errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                "子树高度异常，超过上限 %d", MAX_DEPTH
            )
            level = next
        }
        return height
    }

    /**
     * 环检测：从新父节点沿父链上溯，遇到 movingId 即成环。
     */
    private fun assertNoCycle(
        tenantId: Long,
        spaceId: Long,
        newParent: TaxonomyTermEntity,
        movingId: Long
    ) {
        var current: TaxonomyTermEntity = newParent
        var hops = 0
        while (true) {
            val currentId = current.id
            throwError(
                should = currentId == movingId,
                errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                "移动后形成环"
            )
            val parentId = current.parentId ?: return
            throwError(
                should = ++hops > MAX_DEPTH * 2,
                errorCode = ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID,
                "父词条链异常，疑似成环"
            )
            current = repository.findById(tenantId, spaceId, parentId)
                ?: throwError(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID, "父词条链断裂")
        }
    }

    private fun buildTree(all: List<TaxonomyTermEntity>): List<TaxonomyTermResp> {
        val uuidById = all.mapNotNull { entity -> entity.id?.let { it to entity.uuid } }.toMap()
        val byParent = all.groupBy { it.parentId }
        fun childrenOf(parentId: Long?): List<TaxonomyTermResp> =
            byParent[parentId].orEmpty().map { toResp(it, uuidById[it.parentId], childrenOf(it.id)) }
        return childrenOf(null)
    }

    private fun toResp(
        entity: TaxonomyTermEntity,
        parentUuid: String? = null,
        children: List<TaxonomyTermResp> = emptyList()
    ): TaxonomyTermResp {
        val resolvedParentUuid = parentUuid ?: entity.parentId?.let { parentId ->
            repository.findById(entity.tenantId ?: 0L, entity.spaceId ?: 0L, parentId)?.uuid
        }
        return TaxonomyTermResp(
            uuid = entity.uuid,
            taxonomy = entity.taxonomy,
            category = entity.category,
            parentUuid = resolvedParentUuid,
            name = entity.name,
            description = entity.description,
            status = entity.status,
            sort = entity.sort ?: 0,
            createdAt = entity.createdAt?.toLocalDateTime(),
            children = children
        )
    }

    companion object {
        private const val MAX_DEPTH = IMetadataTaxonomyService.MAX_DEPTH
    }
}
