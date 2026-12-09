package net.uiam.metadata.taxonomy.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.http.HttpStatus
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.taxonomy.domain.entity.TaxonomyTermEntity
import net.uiam.metadata.taxonomy.domain.enums.MetadataTaxonomyEnum
import net.uiam.metadata.taxonomy.domain.req.CreateTaxonomyTermReq
import net.uiam.metadata.taxonomy.domain.req.TaxonomyTermQuery
import net.uiam.metadata.taxonomy.domain.req.UpdateTaxonomyTermReq
import net.uiam.metadata.taxonomy.repository.TaxonomyTermRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 统一树引擎服务单测（纯 Mockito，不连库）。
 *
 * 覆盖：建根/建子、父缺失拒绝、深度上限、组树、平铺过滤、改名/移动、
 * 自身为父/成环拒绝、有子拒删、策略否决、assertReference 放行与拒绝。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class MetadataTaxonomyServiceImplTest {

    private val repository: TaxonomyTermRepository = mock(TaxonomyTermRepository::class.java)
    private val service = MetadataTaxonomyServiceImpl(repository, emptyList())

    private val tenantId = 9L
    private val spaceId = 77L
    private val taxonomy = MetadataTaxonomyEnum.DICT

    private fun term(
        id: Long,
        uuid: String = "term-uuid-$id",
        parentId: Long? = null,
        name: String = "词条$id",
        category: String? = null,
        tenantId: Long = this.tenantId,
        spaceId: Long = this.spaceId
    ) = TaxonomyTermEntity(
        id = id,
        uuid = uuid,
        tenantId = tenantId,
        spaceId = spaceId,
        taxonomy = taxonomy.code,
        parentId = parentId,
        name = name,
        category = category
    )

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    // Mockito 的 any() 在注册匹配器后返回 null，elvis 占位（同 AttributeServiceImplTest 裁定）
    private fun anyTerm(): TaxonomyTermEntity =
        any(TaxonomyTermEntity::class.java) ?: TaxonomyTermEntity()

    // ------------------------------------------------------------------
    // create
    // ------------------------------------------------------------------

    @Test
    fun `create root term`() {
        `when`(repository.insert(anyTerm())).thenReturn(1)

        val resp = service.create(tenantId, spaceId, taxonomy, CreateTaxonomyTermReq(name = "根"))

        assertEquals("根", resp.name)
        val captor = ArgumentCaptor.forClass(TaxonomyTermEntity::class.java)
        verify(repository).insert(captor.capture() ?: TaxonomyTermEntity())
        assertEquals(null, captor.value.parentId)
        assertEquals("dict", captor.value.taxonomy)
    }

    @Test
    fun `create child term resolves parent`() {
        val parent = term(1)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-1")).thenReturn(parent)
        `when`(repository.findById(tenantId, spaceId, 1L)).thenReturn(parent)
        `when`(repository.insert(anyTerm())).thenReturn(1)

        service.create(tenantId, spaceId, taxonomy, CreateTaxonomyTermReq(parentUuid = "term-uuid-1", name = "子"))

        val captor = ArgumentCaptor.forClass(TaxonomyTermEntity::class.java)
        verify(repository).insert(captor.capture() ?: TaxonomyTermEntity())
        assertEquals(1L, captor.value.parentId)
    }

    @Test
    fun `create with missing parent rejects`() {
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "nope")).thenReturn(null)

        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID) {
            service.create(tenantId, spaceId, taxonomy, CreateTaxonomyTermReq(parentUuid = "nope", name = "子"))
        }
    }

    @Test
    fun `create beyond max depth rejects`() {
        // 构造一条 10 层深的父链，第 10 层节点作为新父 → 深度 11 超限
        val chain = (1L..10L).mapIndexed { i, id -> term(id, parentId = if (i == 0) null else id - 1) }
        val deepParent = chain.last()
        `when`(repository.findByUuid(tenantId, spaceId, "dict", deepParent.uuid!!)).thenReturn(deepParent)
        chain.forEach { node ->
            `when`(repository.findById(tenantId, spaceId, node.id!!)).thenReturn(node)
        }

        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID) {
            service.create(tenantId, spaceId, taxonomy, CreateTaxonomyTermReq(parentUuid = deepParent.uuid, name = "超深"))
        }
    }

    // ------------------------------------------------------------------
    // tree / list
    // ------------------------------------------------------------------

    @Test
    fun `tree nests children under roots`() {
        val root1 = term(1)
        val root2 = term(2)
        val child = term(11, parentId = 1)
        `when`(repository.listByScope(tenantId, spaceId, "dict")).thenReturn(listOf(root1, root2, child))

        val tree = service.tree(tenantId, spaceId, taxonomy)

        assertEquals(2, tree.size)
        val root1Node = tree.first { it.uuid == "term-uuid-1" }
        assertEquals(listOf("term-uuid-11"), root1Node.children.map { it.uuid })
        assertEquals("term-uuid-1", root1Node.children.first().parentUuid)
        assertTrue(tree.first { it.uuid == "term-uuid-2" }.children.isEmpty())
    }

    @Test
    fun `list filters by parent category and keyword`() {
        val group = term(1, name = "行业", category = "group")
        val internet = term(2, parentId = 1, name = "互联网")
        val manufacturing = term(3, parentId = 1, name = "制造业")
        `when`(repository.listByScope(tenantId, spaceId, "dict")).thenReturn(listOf(group, internet, manufacturing))
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-1")).thenReturn(group)

        val children = service.list(tenantId, spaceId, taxonomy, TaxonomyTermQuery(parentUuid = "term-uuid-1"))
        assertEquals(listOf("term-uuid-2", "term-uuid-3"), children.map { it.uuid })

        val keyword = service.list(tenantId, spaceId, taxonomy, TaxonomyTermQuery(q = "互联网"))
        assertEquals(listOf("term-uuid-2"), keyword.map { it.uuid })

        val byCategory = service.list(tenantId, spaceId, taxonomy, TaxonomyTermQuery(category = "group"))
        assertEquals(listOf("term-uuid-1"), byCategory.map { it.uuid })
    }

    // ------------------------------------------------------------------
    // update / move
    // ------------------------------------------------------------------

    @Test
    fun `update renames and moves to another parent`() {
        val moving = term(5, parentId = 1)
        val newParent = term(9)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(moving)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-9")).thenReturn(newParent)
        `when`(repository.findById(tenantId, spaceId, 9L)).thenReturn(newParent)
        `when`(repository.listByScope(tenantId, spaceId, "dict")).thenReturn(listOf(moving, newParent))

        val resp = service.update(
            tenantId, spaceId, taxonomy, "term-uuid-5",
            UpdateTaxonomyTermReq(parentUuid = "term-uuid-9", name = "改名")
        )

        assertEquals("改名", resp.name)
        val captor = ArgumentCaptor.forClass(TaxonomyTermEntity::class.java)
        verify(repository).update(captor.capture() ?: TaxonomyTermEntity())
        assertEquals(9L, captor.value.parentId)
    }

    @Test
    fun `update with null parent uuid keeps parent`() {
        val moving = term(5, parentId = 1)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(moving)

        service.update(tenantId, spaceId, taxonomy, "term-uuid-5", UpdateTaxonomyTermReq(name = "只改名"))

        val captor = ArgumentCaptor.forClass(TaxonomyTermEntity::class.java)
        verify(repository).update(captor.capture() ?: TaxonomyTermEntity())
        assertEquals(1L, captor.value.parentId)
    }

    @Test
    fun `move to root with blank parent uuid`() {
        val moving = term(5, parentId = 1)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(moving)

        service.update(
            tenantId, spaceId, taxonomy, "term-uuid-5",
            UpdateTaxonomyTermReq(parentUuid = "", name = "上提为根")
        )

        val captor = ArgumentCaptor.forClass(TaxonomyTermEntity::class.java)
        verify(repository).update(captor.capture() ?: TaxonomyTermEntity())
        assertEquals(null, captor.value.parentId)
    }

    @Test
    fun `move under own descendant rejects as cycle`() {
        // 5 -> 6 -> 9 ：把 5 移到 9 下面应成环
        val moving = term(5)
        val mid = term(6, parentId = 5)
        val newParent = term(9, parentId = 6)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(moving)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-9")).thenReturn(newParent)
        `when`(repository.findById(tenantId, spaceId, 9L)).thenReturn(newParent)
        `when`(repository.findById(tenantId, spaceId, 6L)).thenReturn(mid)
        `when`(repository.listByScope(tenantId, spaceId, "dict")).thenReturn(listOf(moving, mid, newParent))

        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID) {
            service.update(
                tenantId, spaceId, taxonomy, "term-uuid-5",
                UpdateTaxonomyTermReq(parentUuid = "term-uuid-9", name = "成环")
            )
        }
    }

    @Test
    fun `move under itself rejects`() {
        val moving = term(5)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(moving)
        `when`(repository.listByScope(tenantId, spaceId, "dict")).thenReturn(listOf(moving))

        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID) {
            service.update(
                tenantId, spaceId, taxonomy, "term-uuid-5",
                UpdateTaxonomyTermReq(parentUuid = "term-uuid-5", name = "自环")
            )
        }
    }

    // ------------------------------------------------------------------
    // delete
    // ------------------------------------------------------------------

    @Test
    fun `delete with children rejects`() {
        val node = term(5)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(node)
        `when`(repository.existsByParentId(tenantId, spaceId, "dict", 5L)).thenReturn(true)

        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_HAS_CHILDREN) {
            service.delete(tenantId, spaceId, taxonomy, "term-uuid-5")
        }
    }

    @Test
    fun `delete invokes matching policy and deletes`() {
        val node = term(5)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(node)
        `when`(repository.existsByParentId(tenantId, spaceId, "dict", 5L)).thenReturn(false)
        `when`(repository.deleteById(tenantId, spaceId, 5L)).thenReturn(1)

        var invoked = false
        val policy = object : MetadataTaxonomyPolicy {
            override val taxonomy = MetadataTaxonomyEnum.DICT
            override fun onDelete(tenantId: Long, spaceId: Long, termId: Long) {
                invoked = true
            }
        }
        val serviceWithPolicy = MetadataTaxonomyServiceImpl(repository, listOf(policy))

        assertTrue(serviceWithPolicy.delete(tenantId, spaceId, taxonomy, "term-uuid-5"))
        assertTrue(invoked)
    }

    @Test
    fun `policy exception vetoes delete`() {
        val node = term(5)
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(node)
        `when`(repository.existsByParentId(tenantId, spaceId, "dict", 5L)).thenReturn(false)

        val policy = object : MetadataTaxonomyPolicy {
            override val taxonomy = MetadataTaxonomyEnum.DICT
            override fun onDelete(tenantId: Long, spaceId: Long, termId: Long) {
                throw ProblemException(ErrorCodeEnum.TAXONOMY_TERM_PARENT_INVALID.problemCode, "业务否决")
            }
        }
        val serviceWithPolicy = MetadataTaxonomyServiceImpl(repository, listOf(policy))

        assertThrows(ProblemException::class.java) {
            serviceWithPolicy.delete(tenantId, spaceId, taxonomy, "term-uuid-5")
        }
        verify(repository, never()).deleteById(org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.anyLong(), org.mockito.ArgumentMatchers.anyLong())
    }

    // ------------------------------------------------------------------
    // assertReference
    // ------------------------------------------------------------------

    @Test
    fun `assertReference passes on null uuid and existing term`() {
        service.assertReference(tenantId, spaceId, taxonomy, null, null)

        val node = term(5, category = "group")
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(node)
        service.assertReference(tenantId, spaceId, taxonomy, "group", "term-uuid-5")
    }

    @Test
    fun `assertReference rejects missing term and category mismatch`() {
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "nope")).thenReturn(null)
        assertErrorCode(ErrorCodeEnum.TAXONOMY_TERM_NOT_FOUND) {
            service.assertReference(tenantId, spaceId, taxonomy, null, "nope")
        }

        val node = term(5, category = "group")
        `when`(repository.findByUuid(tenantId, spaceId, "dict", "term-uuid-5")).thenReturn(node)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            service.assertReference(tenantId, spaceId, taxonomy, "other", "term-uuid-5")
        }
    }
}
