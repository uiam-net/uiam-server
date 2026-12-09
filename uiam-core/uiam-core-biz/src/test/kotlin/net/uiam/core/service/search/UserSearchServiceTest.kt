package net.uiam.core.service.search

import org.jooq.Condition
import org.jooq.SortField
import org.jooq.SortOrder
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.eq
import org.mockito.Mockito.`when`
import org.mockito.Mockito.inOrder
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.core.context.RequestContext
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.query.UserSearchCondition
import net.uiam.core.domain.query.UserSearchCriteria
import net.uiam.core.domain.query.UserSearchGroup
import net.uiam.metadata.attribute.domain.resp.AttributeValueResp
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.repository.RequestContextTestSupport
import net.uiam.core.search.MembershipFilterCompiler
import net.uiam.core.service.authz.IRoleUuidResolver
import net.uiam.metadata.attribute.service.AttributeServiceImpl
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * UserSearchService 管线单测（纯 Mockito,不连库）。
 *
 * 编译器 [MembershipFilterCompiler] 为真实对象（DSL 仅渲染不执行）,
 * 仓储 / 角色解析器 / 字段校验器全部 mock——用 inOrder 验证管线顺序,
 * 用 captor + jOOQ 真实渲染断言最终 Condition / 排序对象形态。
 *
 * **DB coverage gap:** 不在真实 MySQL/PostgreSQL 上执行,方言语义依赖编译器/仓储各自的测试。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class UserSearchServiceTest {

    private val tenantId = 9L
    private val spaceId = 77L

    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val attributeService: AttributeServiceImpl = mock(AttributeServiceImpl::class.java)
    private val attributeRepository: AttributeRepository = mock(AttributeRepository::class.java)
    private val fieldValuesService: IMembershipAttributeValuesService = mock(IMembershipAttributeValuesService::class.java)
    private val roleUuidResolver: IRoleUuidResolver = mock(IRoleUuidResolver::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)

    /** 真实编译器:仅做结构校验与条件构造,DSLContext 不连库。 */
    private val crypto: net.uiam.core.crypto.UiamCryptoService = net.uiam.core.crypto.TestUiamCryptoKeys.service()
    private val compiler: MembershipFilterCompiler = MembershipFilterCompiler(DSL.using(SQLDialect.MYSQL), crypto)

    private val service = UserSearchService(
        membershipRepository = membershipRepository,
        attributeService = attributeService,
        attributeRepository = attributeRepository,
        fieldValuesService = fieldValuesService,
        membershipFilterCompiler = compiler,
        tenantRepository = tenantRepository,
        roleUuidResolver = roleUuidResolver,
    )

    // ================================ Fixtures ================================

    private fun membership(id: Long, username: String) = MembershipEntity(
        id = id,
        uuid = "m-uuid-$id",
        tenantId = tenantId,
        spaceId = spaceId,
        username = username,
        displayName = "显示$username",
        email = "$username@example.com",
        status = 1,
    )

    private val selectField = AttributeEntity(
        id = 105L,
        uuid = "uuid-select",
        tenantId = tenantId,
        spaceId = spaceId,
        fieldKey = "k_105",
        displayName = "等级",
        category = "custom",
        valueType = "select",
        filterable = true,
    )

    private val selectOption = AttributeOptionEntity(
        id = 501L,
        uuid = "opt-vip",
        tenantId = tenantId,
        spaceId = spaceId,
        fieldId = 105L,
        optionLabel = "VIP",
        optionValue = "VIP",
    )

    private fun leaf(
        field: String? = null,
        fieldUuid: String? = null,
        operator: String,
        value: Any? = null,
    ) = UserSearchCondition(field = field, fieldUuid = fieldUuid, operator = operator, value = value)

    private fun nestedGroup(logic: String, conditions: List<UserSearchCondition>) =
        UserSearchCondition(logic = logic, conditions = conditions)

    private fun criteria(root: UserSearchGroup, pageNum: Long = 1, pageSize: Long = 20, sortBy: String? = null, sortDirection: String? = null) =
        UserSearchCriteria(
            root = root,
            pageNum = pageNum,
            pageSize = pageSize,
            sortBy = sortBy,
            sortDirection = sortDirection,
        )

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    /** 小写化并剥离方言标识符引用(MySQL 反引号),统一断言形态。 */
    private fun clean(sql: String) = sql.lowercase().replace("`", "")

    private fun render(condition: Condition) = clean(DSL.using(SQLDialect.MYSQL).render(condition))

    // Mockito 的 any()/capture() 在注册匹配器后返回 null,直接传给 Kotlin 非空参数会抛
    // NPE —— elvis 占位（实参被 Mockito 忽略）,语义等价 mockito-kotlin 的 any()
    // （仓库不引 mockito-kotlin,Task 6 裁定,同 AttributeServiceImplTest）。
    private fun anyCondition(): Condition = any() ?: DSL.trueCondition()

    private fun anySorts(): Collection<SortField<*>> = any() ?: emptyList()

    private fun anyMemberships(): List<MembershipEntity> = any() ?: emptyList()

    private fun anyFieldUuids(): Set<String> = any() ?: emptySet()

    private fun captureCondition(captor: ArgumentCaptor<Condition>): Condition =
        captor.capture() ?: DSL.trueCondition()

    @Suppress("UNCHECKED_CAST")
    private fun captureSorts(captor: ArgumentCaptor<Collection<SortField<*>>>): Collection<SortField<*>> =
        captor.capture() ?: emptyList()

    private fun sortCaptor(): ArgumentCaptor<Collection<SortField<*>>> =
        ArgumentCaptor.forClass(Collection::class.java) as ArgumentCaptor<Collection<SortField<*>>>

    // ================================ Step 1: 管线顺序 + 产物形态 ================================

    @Test
    fun `pipeline resolves roles then validates fields then options then pages then enrichs`() {
        // 树:and[ username eq, or[ role_uuid in, field_uuid contains_any ] ] —— role/field 叶都在嵌套组内
        val root = UserSearchGroup(
            logic = "and",
            conditions = listOf(
                leaf(field = "username", operator = "eq", value = "zhang"),
                nestedGroup(
                    "or",
                    listOf(
                        leaf(field = "role_uuid", operator = "in", value = listOf("role-a", "role-b")),
                        leaf(fieldUuid = "uuid-select", operator = "contains_any", value = listOf("opt-vip")),
                    )
                ),
            )
        )
        val m1 = membership(1L, "zhang")
        val m2 = membership(2L, "li")
        val enriched1 = listOf(
            AttributeValueResp("uuid-select", "k_105", "等级", "custom", "select", "VIP", optionUuid = "opt-vip")
        )

        `when`(roleUuidResolver.findRoleIdByUuid(tenantId, "role-a")).thenReturn(9001L)
        `when`(roleUuidResolver.findRoleIdByUuid(tenantId, "role-b")).thenReturn(9002L)
        `when`(attributeService.validateSearchFields(tenantId, spaceId, setOf("uuid-select")))
            .thenReturn(mapOf("uuid-select" to selectField))
        `when`(attributeRepository.listOptionsByFieldIds(setOf(105L)))
            .thenReturn(mapOf(105L to listOf(selectOption)))
        `when`(tenantRepository.findTenantById(tenantId))
            .thenReturn(TenantEntity(id = tenantId, uuid = "tenant-uuid"))
        `when`(membershipRepository.pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong()))
            .thenReturn(PageResult.of(listOf(m1, m2), 2, 2, 50))
        `when`(fieldValuesService.enrichListValues(listOf(m1, m2)))
            .thenReturn(mapOf(1L to enriched1))

        val result = RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
            service.search(criteria(root, pageNum = 2, pageSize = 50))
        }

        // ---- 管线顺序(嵌套组内的 role_uuid / field_uuid 叶同样被收集) ----
        val order = inOrder(roleUuidResolver, attributeService, attributeRepository, membershipRepository, fieldValuesService)
        order.verify(roleUuidResolver).findRoleIdByUuid(tenantId, "role-a")
        order.verify(roleUuidResolver).findRoleIdByUuid(tenantId, "role-b")
        order.verify(attributeService).validateSearchFields(tenantId, spaceId, setOf("uuid-select"))
        order.verify(attributeRepository).listOptionsByFieldIds(setOf(105L))
        val conditionCaptor = ArgumentCaptor.forClass(Condition::class.java)
        val sortCaptor = sortCaptor()
        order.verify(membershipRepository).pageMembershipsByCondition(
            captureCondition(conditionCaptor), captureSorts(sortCaptor), eq(2L), eq(50L)
        )
        order.verify(fieldValuesService).enrichListValues(anyMemberships())

        // ---- Condition 形态:基线谓词 + 编译产物(真实渲染) ----
        val sql = render(conditionCaptor.value)
        assertTrue(sql.contains("tenant_id = ?"), sql)
        assertTrue(sql.contains("space_id = ?"), sql)
        assertTrue(sql.contains("deleted_at is null"), sql)
        assertTrue(sql.contains("username = ?"), sql)
        assertTrue(sql.contains("exists"), sql)
        assertTrue(sql.contains("authz_subject_roles"), sql)
        assertTrue(sql.contains("role_id in (?, ?)"), sql)
        assertTrue(sql.contains("json_contains"), sql)

        // ---- 默认排序:created_at desc(映射为 jOOQ 排序对象,非 SQL 拼接) ----
        assertEquals(1, sortCaptor.value.size)
        assertEquals("created_at", sortCaptor.value.first().name.lowercase())
        assertEquals(SortOrder.DESC, sortCaptor.value.first().order)

        // ---- 响应映射:UserResp + tenantUuid + customFields 回填 + 分页元信息透传 ----
        assertEquals(2, result.data.size)
        assertEquals("m-uuid-1", result.data[0].id)
        assertEquals("tenant-uuid", result.data[0].tenantId)
        assertEquals("zhang", result.data[0].username)
        assertEquals(enriched1, result.data[0].customFields)
        // 翻译表无该成员条目时原样透传 null(与 SpaceMembershipController 列表回填行为一致)
        assertEquals(null, result.data[1].customFields)
        assertEquals(2L, result.pagination.total)
        assertEquals(2L, result.pagination.page)
        assertEquals(50L, result.pagination.size)

        verify(tenantRepository).findTenantById(tenantId)
    }

    // ================================ Step 2: 上下文缺失 ================================

    @Test
    fun `missing space context throws INVALID_PARAMETER before any pipeline step`() {
        val ex = RequestContextTestSupport.withTenant(tenantId) {
            assertErrorCode(ErrorCodeEnum.INVALID_PARAMETER) {
                service.search(criteria(UserSearchGroup("and", listOf(leaf(field = "username", operator = "eq", value = "a")))))
            }
        }
        assertTrue(ex.message!!.contains("空间"), ex.message)
        verifyNoInteractions(membershipRepository, attributeService, attributeRepository, roleUuidResolver)
    }

    @Test
    fun `missing tenant context throws tenant_context_required problem`() {
        RequestContext.clear()
        try {
            // R18 第二波：RequestContext.requireTenantId 换接 throwError（原裸 IllegalStateException → 500）
            assertErrorCode(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) {
                service.search(criteria(UserSearchGroup("and", listOf(leaf(field = "username", operator = "eq", value = "a")))))
            }
        } finally {
            RequestContext.clear()
        }
        verifyNoInteractions(membershipRepository)
    }

    // ================================ Step 3: role_uuid 解析失败 ================================

    @Test
    fun `unknown role uuid throws SEARCH_INVALID before field validation`() {
        `when`(roleUuidResolver.findRoleIdByUuid(tenantId, "role-x")).thenReturn(null)

        val root = UserSearchGroup(
            "and",
            listOf(
                leaf(field = "role_uuid", operator = "eq", value = "role-x"),
                leaf(fieldUuid = "uuid-select", operator = "eq", value = "opt-vip"),
            )
        )

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            RequestContextTestSupport.withTenantSpace(tenantId, spaceId) { service.search(criteria(root)) }
        }
        // 解析失败必须发生在字段校验/查询之前
        verify(attributeService, never()).validateSearchFields(anyLong(), anyLong(), anyFieldUuids())
        verifyNoInteractions(membershipRepository)
    }

    // ================================ Step 4: sortBy 白名单 ================================

    @Test
    fun `sortBy outside whitelist throws SEARCH_INVALID before paging`() {
        val root = UserSearchGroup("and", listOf(leaf(field = "username", operator = "eq", value = "zhang")))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
                service.search(criteria(root, sortBy = "password_hash"))
            }
        }
        verify(membershipRepository, never()).pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong())
    }

    @Test
    fun `invalid sort direction throws SEARCH_INVALID`() {
        val root = UserSearchGroup("and", listOf(leaf(field = "username", operator = "eq", value = "zhang")))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_SEARCH_INVALID) {
            RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
                service.search(criteria(root, sortBy = "username", sortDirection = "random"))
            }
        }
        verify(membershipRepository, never()).pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong())
    }

    @Test
    fun `whitelisted sortBy maps to jooq sort field with direction`() {
        val root = UserSearchGroup("and", listOf(leaf(field = "username", operator = "eq", value = "zhang")))
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(TenantEntity(id = tenantId, uuid = "tenant-uuid"))
        `when`(membershipRepository.pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong()))
            .thenReturn(PageResult.of(emptyList<MembershipEntity>(), 0, 1, 20))
        `when`(fieldValuesService.enrichListValues(emptyList())).thenReturn(emptyMap())

        RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
            service.search(criteria(root, sortBy = "username", sortDirection = "asc"))
        }

        val sortCaptor = sortCaptor()
        verify(membershipRepository).pageMembershipsByCondition(anyCondition(), captureSorts(sortCaptor), eq(1L), eq(20L))
        assertEquals(1, sortCaptor.value.size)
        assertEquals("username", sortCaptor.value.first().name.lowercase())
        assertEquals(SortOrder.ASC, sortCaptor.value.first().order)
    }

    // ================================ Step 5: 空 filter 树 = 纯浏览 ================================

    @Test
    fun `empty filter tree is pure browse without validation or role resolution`() {
        val root = UserSearchGroup("and", conditions = emptyList())
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(TenantEntity(id = tenantId, uuid = "tenant-uuid"))
        `when`(membershipRepository.pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong()))
            .thenReturn(PageResult.of(emptyList<MembershipEntity>(), 0, 1, 20))
        `when`(fieldValuesService.enrichListValues(emptyList())).thenReturn(emptyMap())

        RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
            service.search(criteria(root))
        }

        // 空树不触发 role 解析 / 字段校验 / 选项表
        verifyNoInteractions(roleUuidResolver, attributeService, attributeRepository)
        val conditionCaptor = ArgumentCaptor.forClass(Condition::class.java)
        verify(membershipRepository).pageMembershipsByCondition(captureCondition(conditionCaptor), anySorts(), anyLong(), anyLong())
        // Condition 仅剩基线谓词,不含任何过滤产物
        val sql = render(conditionCaptor.value)
        assertTrue(sql.contains("tenant_id = ?"), sql)
        assertTrue(sql.contains("space_id = ?"), sql)
        assertTrue(sql.contains("deleted_at is null"), sql)
        assertTrue(!sql.contains("username"), sql)
        assertTrue(!sql.contains("exists"), sql)
        // 纯浏览仍回填 list_visible 字段值
        verify(fieldValuesService).enrichListValues(emptyList())
    }

    // ================================ Step 6: 去重与错误传播 ================================

    @Test
    fun `duplicate role uuids resolve exactly once`() {
        `when`(roleUuidResolver.findRoleIdByUuid(tenantId, "role-a")).thenReturn(9001L)
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(TenantEntity(id = tenantId, uuid = "tenant-uuid"))
        `when`(membershipRepository.pageMembershipsByCondition(anyCondition(), anySorts(), anyLong(), anyLong()))
            .thenReturn(PageResult.of(emptyList<MembershipEntity>(), 0, 1, 20))
        `when`(fieldValuesService.enrichListValues(emptyList())).thenReturn(emptyMap())

        val root = UserSearchGroup(
            "and",
            listOf(
                leaf(field = "role_uuid", operator = "eq", value = "role-a"),
                leaf(field = "role_uuid", operator = "in", value = listOf("role-a")),
            )
        )

        RequestContextTestSupport.withTenantSpace(tenantId, spaceId) {
            service.search(criteria(root))
        }
        verify(roleUuidResolver, times(1)).findRoleIdByUuid(tenantId, "role-a")
    }

    @Test
    fun `not filterable field error propagates without swallowing`() {
        `when`(attributeService.validateSearchFields(tenantId, spaceId, setOf("uuid-select")))
            .thenThrow(ProblemException(ErrorCodeEnum.ATTRIBUTE_NOT_FILTERABLE.problemCode, "字段不支持搜索"))

        val root = UserSearchGroup("and", listOf(leaf(fieldUuid = "uuid-select", operator = "eq", value = "opt-vip")))

        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_NOT_FILTERABLE) {
            RequestContextTestSupport.withTenantSpace(tenantId, spaceId) { service.search(criteria(root)) }
        }
        verifyNoInteractions(membershipRepository)
    }
}
