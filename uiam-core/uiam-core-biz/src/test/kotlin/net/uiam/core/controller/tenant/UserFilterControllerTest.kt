package net.uiam.core.controller.tenant

import jakarta.validation.constraints.NotBlank
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.UserFilterEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.CreateUserFilterReq
import net.uiam.core.domain.req.UpdateUserFilterReq
import net.uiam.core.repository.UserFilterRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.JsonNode
import tools.jackson.databind.json.JsonMapper
import kotlin.reflect.full.memberProperties

/**
 * 保存筛选控制器单测（纯 Mockito，不连库、不起 Spring 上下文）。
 *
 * 覆盖 Task 15 契约：
 * - owner 强制会话用户：请求体无 owner 字段；findByUuid/update/softDelete 调用参数恒含
 *   RequestContext.getUserId()；
 * - uuid 寻址 + owner 谓词双重隔离：查不到即 40432 USER_FILTER_NOT_FOUND（不泄露存在性）；
 * - 保存仅非空校验：name 非空（create 由 @NotBlank 兜底）+ filter 含 root 组 →
 *   VALIDATION_ERROR（与 Task 11/12 校验风格一致）；空组 root（{"root":{}}）→ 40034；
 * - PATCH 只改 name + filter_json（owner/scope 不动）；DELETE 软删语义。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
class UserFilterControllerTest {

    private val repository: UserFilterRepository = mock(UserFilterRepository::class.java)
    private val objectMapper: tools.jackson.databind.ObjectMapper =
        tools.jackson.databind.json.JsonMapper.builder().findAndAddModules().build()
    private val validator: jakarta.validation.Validator =
        jakarta.validation.Validation.buildDefaultValidatorFactory().validator
    private val controller = UserFilterController(repository, objectMapper, validator)

    // Jackson 3（tools.jackson，生产同款）+ kotlin 模块
    private val mapper = JsonMapper.builder().findAndAddModules().build()

    private val tenantId = 9L
    private val spaceId = 77L
    private val ownerUserId = 55L

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
        RequestContext.setTenantId(tenantId)
        RequestContext.setSpaceId(spaceId)
        RequestContext.setUserId(ownerUserId)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun assertErrorCode(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    private fun criteriaNode(rootJson: String? = """{"logic":"and","conditions":[{"field":"status","operator":"eq","value":1}]}"""): JsonNode? =
        rootJson?.let { mapper.readValue("""{"root":$it}""", JsonNode::class.java) }

    /**
     * any() 匹配器返回 null，直接传给非空 Kotlin 参数会触发 NPE；
     * 以 ?: 哑实例兜底（匹配器已在调用时注册，实参值不影响匹配），同 AttributeControllerTest 惯用法。
     */
    private fun anyEntity(): UserFilterEntity =
        org.mockito.ArgumentMatchers.any(UserFilterEntity::class.java) ?: UserFilterEntity()

    /** 同上：any() 返回 null 触发非空参数 NPE，以哑实例兜底（匹配器已在调用时注册）。 */
    private fun anyCondition(): org.jooq.Condition? =
        // blank filter/q 时编译产物为 null：any(Class) 不匹配 null，须用 nullable
        org.mockito.ArgumentMatchers.nullable(org.jooq.Condition::class.java)

    private fun anySortFields(): Collection<org.jooq.SortField<*>> =
        org.mockito.ArgumentMatchers.any() ?: emptyList()

    private fun ownedEntity(): UserFilterEntity = UserFilterEntity(
        id = 100L,
        uuid = "u-1",
        tenantId = tenantId,
        spaceId = spaceId,
        ownerUserId = ownerUserId,
        name = "在职成员",
        filterJson = """{"root":{"logic":"and","conditions":[]}}"""
    )

    // ================================ create ================================

    @Test
    fun `create persists filter owned by session user with serialized criteria`() {
        // insert 回填 uuid（真实仓储由 SnowflakeIdGenerator 完成，mock 以 thenAnswer 模拟）
        `when`(repository.insert(anyEntity())).thenAnswer { invocation ->
            val entity = invocation.getArgument<UserFilterEntity>(0)
            entity.uuid = "gen-uuid-1"
            1
        }

        val resp = controller.create(CreateUserFilterReq(name = "VIP 会员", filter = criteriaNode()))

        assertEquals("gen-uuid-1", resp.uuid)
        assertEquals("VIP 会员", resp.name)
        assertTrue(resp.filter?.get("root")?.isObject == true, "resp filter must echo criteria tree")

        val captor = ArgumentCaptor.forClass(UserFilterEntity::class.java)
        verify(repository).insert(captor.capture() ?: UserFilterEntity())
        val saved = captor.value
        assertEquals(tenantId, saved.tenantId)
        assertEquals(spaceId, saved.spaceId)
        assertEquals(ownerUserId, saved.ownerUserId)
        assertEquals("VIP 会员", saved.name)
        assertEquals(ownerUserId, saved.createdBy)
        assertTrue(saved.filterJson!!.contains("\"root\""), "stored filter_json must contain root; got ${saved.filterJson}")
    }

    @Test
    fun `create request contract carries no owner field`() {
        // Kotlin 属性与序列化 JSON 双向断言：owner 只能来自会话，绝不来自请求体
        val createProps = CreateUserFilterReq::class.memberProperties.map { it.name }
        assertTrue(createProps.none { it.contains("owner", ignoreCase = true) }, "create req must not expose owner; got $createProps")
        val updateProps = UpdateUserFilterReq::class.memberProperties.map { it.name }
        assertTrue(updateProps.none { it.contains("owner", ignoreCase = true) }, "update req must not expose owner; got $updateProps")

        val json = mapper.writeValueAsString(CreateUserFilterReq(name = "n", filter = criteriaNode()))
        assertFalse(json.contains("owner"), "req json must not contain owner; got $json")
    }

    @Test
    fun `create req name is annotated NotBlank like task 11-12 validation style`() {
        // @field:NotBlank 落在 Java 字段上（Spring 校验路径），反射字段而非 Kotlin 属性
        val nameField = CreateUserFilterReq::class.java.getDeclaredField("name")
        assertTrue(
            nameField.getAnnotation(NotBlank::class.java) != null,
            "create req name must carry @NotBlank (framework VALIDATION path)"
        )
    }

    @Test
    fun `create without session user fails AUTHENTICATION_FAILED`() {
        RequestContext.set(RequestContext.Context(tenantId = tenantId, spaceId = spaceId))

        assertErrorCode(ErrorCodeEnum.AUTHENTICATION_FAILED) {
            controller.create(CreateUserFilterReq(name = "n", filter = criteriaNode()))
        }
        verifyNoInteractions(repository)
    }

    @Test
    fun `create with missing or non-object root fails VALIDATION_ERROR`() {
        assertErrorCode(ErrorCodeEnum.VALIDATION_ERROR) {
            controller.create(CreateUserFilterReq(name = "n", filter = criteriaNode(rootJson = null)))
        }
        assertErrorCode(ErrorCodeEnum.VALIDATION_ERROR) {
            controller.create(CreateUserFilterReq(name = "n", filter = mapper.readValue("""{"page_num":2}""", JsonNode::class.java)))
        }
        assertErrorCode(ErrorCodeEnum.VALIDATION_ERROR) {
            controller.create(CreateUserFilterReq(name = "n", filter = mapper.readValue("""{"root":"and"}""", JsonNode::class.java)))
        }
        verifyNoInteractions(repository)
    }

    @Test
    fun `create and update with empty object root fails 40034`() {
        // 空组（{"root":{}}）在搜索编译期本就 40036；保存时空 root 无意义 → 40034
        val emptyRoot = mapper.readValue("""{"root":{}}""", JsonNode::class.java)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            controller.create(CreateUserFilterReq(name = "n", filter = emptyRoot))
        }

        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)
        assertErrorCode(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID) {
            controller.update("u-1", objectMapper.readTree("""{"filter":{"root":{}}}"""))
        }
        verify(repository, never()).insert(anyEntity())
        verify(repository, never()).update(anyEntity())
    }

    // ================================ page / get ================================

    @Test
    fun `page passes tenant space owner compiled filter and paging to repository`() {
        `when`(
            repository.pageByOwnerFilter(
                org.mockito.ArgumentMatchers.eq(tenantId),
                org.mockito.ArgumentMatchers.eq(spaceId),
                org.mockito.ArgumentMatchers.eq(ownerUserId),
                anyCondition(),
                anySortFields(),
                org.mockito.ArgumentMatchers.eq(2L),
                org.mockito.ArgumentMatchers.eq(10L)
            )
        ).thenReturn(PageResult.of(listOf(ownedEntity()), 1, 2, 10))

        // 标准五参 + legacy pageNum/pageSize（2/10 走 legacy 通道同样生效）
        val result = controller.page(q = null, filter = null, sort = null, page = null, size = null, pageNum = 2, pageSize = 10)

        verify(repository).pageByOwnerFilter(
            org.mockito.ArgumentMatchers.eq(tenantId),
            org.mockito.ArgumentMatchers.eq(spaceId),
            org.mockito.ArgumentMatchers.eq(ownerUserId),
            anyCondition(),
            anySortFields(),
            org.mockito.ArgumentMatchers.eq(2L),
            org.mockito.ArgumentMatchers.eq(10L)
        )
        assertEquals(1, result.data.size)
        assertEquals("u-1", result.data.single().uuid)
        assertTrue(result.data.single().filter?.get("root")?.isObject == true)
    }

    @Test
    fun `getByUuid returns detail for owned filter`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)

        val resp = controller.getByUuid("u-1")

        assertEquals("u-1", resp.uuid)
        assertEquals("在职成员", resp.name)
    }

    @Test
    fun `getByUuid with unknown or foreign uuid fails USER_FILTER_NOT_FOUND`() {
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "ghost")).thenReturn(null)

        assertErrorCode(ErrorCodeEnum.USER_FILTER_NOT_FOUND) {
            controller.getByUuid("ghost")
        }
        // owner 谓词在仓储查询里：改他人 filter 查不到 → 统一 404，不泄露存在性
        verify(repository).findByUuid(tenantId, spaceId, ownerUserId, "ghost")
    }

    @Test
    fun `missing space context fails INVALID_PARAMETER`() {
        RequestContext.set(RequestContext.Context(tenantId = tenantId, userId = ownerUserId))

        assertErrorCode(ErrorCodeEnum.INVALID_PARAMETER) {
            controller.page(q = null, filter = null, sort = null, page = null, size = null, pageNum = 1, pageSize = 20)
        }
        verifyNoInteractions(repository)
    }

    // ================================ update（PATCH） ================================

    @Test
    fun `update patches name and filter only keeping owner and scope`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)
        `when`(repository.update(anyEntity())).thenReturn(1)

        val resp = controller.update(
            "u-1",
            objectMapper.readTree(criteriaNode().let { mapper.writeValueAsString(mapOf("name" to "已改名", "filter" to it)) })
        )

        val captor = ArgumentCaptor.forClass(UserFilterEntity::class.java)
        verify(repository).update(captor.capture() ?: UserFilterEntity())
        val updated = captor.value
        assertEquals("已改名", updated.name)
        assertTrue(updated.filterJson!!.contains("\"root\""), "patched filter_json must carry new tree")
        // PATCH 不可触碰 owner/scope（读改写来源实体，恒保持原值）
        assertEquals(ownerUserId, updated.ownerUserId)
        assertEquals(tenantId, updated.tenantId)
        assertEquals(spaceId, updated.spaceId)
        assertEquals(100L, updated.id)

        assertEquals("已改名", resp.name)
        assertTrue(resp.filter?.get("root")?.isObject == true)
    }

    @Test
    fun `update on foreign owned filter fails USER_FILTER_NOT_FOUND and never writes`() {
        // 仓储 findByUuid 带 owner 谓词：他人 filter 查询即落空
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(null)

        assertErrorCode(ErrorCodeEnum.USER_FILTER_NOT_FOUND) {
            controller.update("u-1", objectMapper.readTree("""{"name":"x","filter":{"root":{"logic":"and","conditions":[]}}}"""))
        }
        verify(repository, never()).update(anyEntity())
    }

    @Test
    fun `update with blank name fails VALIDATION_ERROR`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)

        assertErrorCode(ErrorCodeEnum.VALIDATION_ERROR) {
            controller.update("u-1", objectMapper.readTree("""{"name":"  "}"""))
        }
        verify(repository, never()).update(anyEntity())
    }

    @Test
    fun `update with filter missing root fails VALIDATION_ERROR`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)

        assertErrorCode(ErrorCodeEnum.VALIDATION_ERROR) {
            controller.update("u-1", objectMapper.readTree("""{"filter":{"page_size":5}}"""))
        }
        verify(repository, never()).update(anyEntity())
    }

    @Test
    fun `update with all null fields keeps original values`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)
        `when`(repository.update(anyEntity())).thenReturn(1)

        val resp = controller.update("u-1", objectMapper.readTree("{}"))

        val captor = ArgumentCaptor.forClass(UserFilterEntity::class.java)
        verify(repository).update(captor.capture() ?: UserFilterEntity())
        assertEquals("在职成员", captor.value.name)
        assertEquals("""{"root":{"logic":"and","conditions":[]}}""", captor.value.filterJson)
        assertEquals("在职成员", resp.name)
    }

    // ================================ delete（软删） ================================

    @Test
    fun `delete soft-deletes owned filter by id with owner guard`() {
        val entity = ownedEntity()
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "u-1")).thenReturn(entity)
        `when`(repository.softDelete(100L, ownerUserId, ownerUserId)).thenReturn(1)

        controller.delete("u-1")

        verify(repository).softDelete(100L, ownerUserId, ownerUserId)
    }

    @Test
    fun `delete unknown uuid fails USER_FILTER_NOT_FOUND and never deletes`() {
        `when`(repository.findByUuid(tenantId, spaceId, ownerUserId, "ghost")).thenReturn(null)

        assertErrorCode(ErrorCodeEnum.USER_FILTER_NOT_FOUND) {
            controller.delete("ghost")
        }
        verify(repository, never()).softDelete(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.any()
        )
    }

    @Test
    fun `delete without session user fails AUTHENTICATION_FAILED`() {
        RequestContext.set(RequestContext.Context(tenantId = tenantId, spaceId = spaceId))

        assertErrorCode(ErrorCodeEnum.AUTHENTICATION_FAILED) {
            controller.delete("u-1")
        }
        verifyNoInteractions(repository)
    }
}
