package net.uiam.metadata.taxonomy.domain.entity

import java.time.OffsetDateTime

/**
 * 分类词条实体（metadata_taxonomy_terms，物理删除）
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class TaxonomyTermEntity(
    var id: Long? = null,
    var uuid: String? = null,
    var tenantId: Long? = null,
    var spaceId: Long? = null,
    var taxonomy: String? = null,
    var category: String? = null,
    var parentId: Long? = null,
    var name: String? = null,
    var description: String? = null,
    var status: String? = "ACTIVE",
    var sort: Int? = 0,
    var createdBy: Long? = null,
    var createdAt: OffsetDateTime? = null,
    var updatedAt: OffsetDateTime? = null
)
