package net.uiam.agent.service.impl

import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito
import org.mockito.Mockito.`when` as whenever
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.req.template.AgentTemplateCreateReq
import net.uiam.agent.domain.req.template.AgentTemplateUpdateReq
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.search.AgentTemplateRsqlFilterAdapter
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * [AgentTemplateServiceImpl] 单元测试（模板 CRUD + 版本化 + 引用删除保护）。
 *
 * 仓储用原生 Mockito mock；租户上下文用 [RequestContext] ThreadLocal 注入
 * （同 AgentIdentityServiceImplTest：不引 mockito-kotlin，any() 用 elvis 兜底）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@DisplayName("AgentTemplateService - Agent 模板管理")
class AgentTemplateServiceImplTest {

    private val repository: AgentTemplateRepository = Mockito.mock(AgentTemplateRepository::class.java)
    private val tenantRepository: TenantRepository = Mockito.mock(TenantRepository::class.java)
    private val service = AgentTemplateServiceImpl(repository, tenantRepository)

    private val code = "data-export"
    private val version = "1.0.0"

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(1L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun req(
        code: String = this.code,
        version: String = this.version,
        roleIds: List<Long>? = null,
        scopes: List<String>? = null,
        boundary: Map<String, Any>? = null,
        riskLevel: String? = null
    ) = AgentTemplateCreateReq(
        code = code,
        name = "数据导出服务",
        version = version,
        roleIds = roleIds,
        scopes = scopes,
        boundary = boundary,
        riskLevel = riskLevel
    )

    private fun entity(
        roleIds: String? = null,
        scopes: String? = null,
        boundary: String? = null,
        tenantId: Long? = 1L
    ) = AgentTemplateEntity(
        id = 99L,
        uuid = "tpl-uuid",
        tenantId = tenantId,
        code = code,
        name = "数据导出服务",
        displayName = "数据导出",
        version = version,
        roleIds = roleIds,
        scopes = scopes,
        boundary = boundary,
        allowDelegation = false,
        maxTokenTtlSeconds = 900,
        maxSessionTtlSeconds = 1800,
        maxDelegationDepth = 3,
        riskLevel = AgentTemplateEntity.RISK_MEDIUM,
        status = 1,
        createdAt = OffsetDateTime.now(),
        updatedAt = OffsetDateTime.now()
    )

    // Mockito 的 any() 在注册匹配器后返回 null，直接传给 Kotlin 非空参数会抛
    // "must not be null" NPE —— 用 elvis 提供非空占位值（语义等价 mockito-kotlin 的 any()）
    private fun anyEntity(): AgentTemplateEntity =
        org.mockito.ArgumentMatchers.any(AgentTemplateEntity::class.java) ?: AgentTemplateEntity()

    @Nested
    @DisplayName("创建（create）")
    inner class Create {

        @Test
        fun `合法创建成功且缺省值对齐 DB 默认`() {
            whenever(repository.findByCode(1L, code, version)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            val resp = service.create(req())

            assertEquals(code, resp.code)
            assertEquals(version, resp.version)
            assertEquals("数据导出服务", resp.name)
            assertTrue(!resp.id.isNullOrBlank())
            assertEquals(1L, resp.internalTenantId)
            assertEquals(0, resp.rolesCount)
            assertNull(resp.internalRoleIds)

            val captor = ArgumentCaptor.forClass(AgentTemplateEntity::class.java)
            verify(repository).insert(captor.capture() ?: AgentTemplateEntity())
            assertEquals(1L, captor.value.tenantId)
            assertEquals(AgentTemplateEntity.RISK_MEDIUM, captor.value.riskLevel)
            assertEquals(1, captor.value.status)
            assertNull(captor.value.roleIds)
        }

        @Test
        fun `同租户 code+version 撞码被拒绝且错误码为 40914`() {
            whenever(repository.findByCode(1L, code, version)).thenReturn(entity())

            val ex = assertThrows<ProblemException> { service.create(req()) }

            assertEquals(ErrorCodeEnum.AGENT_CODE_DUPLICATED.problemCode, ex.code)
            assertTrue(ex.message!!.contains("模板编码已存在"))
            assertTrue(ex.message!!.contains("$code@$version"))
            verify(repository, never()).insert(anyEntity())
        }

        @Test
        fun `code 与 version 前后空白被 trim 后查重与落库`() {
            whenever(repository.findByCode(1L, code, version)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            service.create(req(code = "  $code  ", version = " $version "))

            val captor = ArgumentCaptor.forClass(AgentTemplateEntity::class.java)
            verify(repository).insert(captor.capture() ?: AgentTemplateEntity())
            assertEquals(code, captor.value.code)
            assertEquals(version, captor.value.version)
        }

        @Test
        fun `role_ids_scopes_boundary 经 JSON 序列化落库并回读往返`() {
            whenever(repository.findByCode(1L, code, version)).thenReturn(null)
            whenever(repository.nextId()).thenReturn(100L)

            val resp = service.create(
                req(
                    roleIds = listOf(11L, 22L),
                    scopes = listOf("read:users", "export:data"),
                    boundary = mapOf(
                        "denied_actions" to listOf("delete:tenant"),
                        "max_data_classification" to "S3"
                    )
                )
            )

            // 落库侧：实体保存原始 JSON 文本
            val captor = ArgumentCaptor.forClass(AgentTemplateEntity::class.java)
            verify(repository).insert(captor.capture() ?: AgentTemplateEntity())
            assertTrue(captor.value.roleIds!!.contains("11"))
            assertTrue(captor.value.scopes!!.contains("read:users"))
            assertTrue(captor.value.boundary!!.contains("denied_actions"))

            // 回读侧：Resp 从 JSON 文本解析回结构化值（裁决 R6：role_ids 只出计数）
            assertEquals(listOf(11L, 22L), resp.internalRoleIds)
            assertEquals(2, resp.rolesCount)
            assertEquals(listOf("read:users", "export:data"), resp.scopes)
            assertEquals("S3", resp.boundary!!["max_data_classification"])
        }
    }

    @Nested
    @DisplayName("查询（getByUuid / pageByFilter）")
    inner class Query {

        @Test
        fun `按 uuid 查询返回模板并解析租户 uuid`() {
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(
                entity(
                    roleIds = "[11,22]",
                    scopes = "[\"read:users\"]",
                    boundary = "{\"max_data_classification\":\"S3\"}"
                )
            )
            whenever(tenantRepository.findTenantById(1L)).thenReturn(
                net.uiam.core.domain.entity.TenantEntity(uuid = "tenant-uuid")
            )

            val resp = service.getByUuid("tpl-uuid")

            assertEquals(code, resp?.code)
            assertEquals(version, resp?.version)
            assertEquals(listOf(11L, 22L), resp?.internalRoleIds)
            assertEquals(2, resp?.rolesCount)
            assertEquals(listOf("read:users"), resp?.scopes)
            assertEquals("S3", resp?.boundary?.get("max_data_classification"))
            assertEquals("tenant-uuid", resp?.tenantId)
        }

        @Test
        fun `读路径含系统内置模板且 tenant_id 为 0 的模板 tenantId 解析为 null`() {
            // 读查找带 tenant_id = current OR tenant_id = 0 哨兵（repository 实现），
            // 这里 mock 读查找直接返回 tenant_id=0 行，验证 Resp 组装语义
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(entity(tenantId = 0L))

            val resp = service.getByUuid("tpl-uuid")

            assertEquals(code, resp?.code)
            assertNull(resp?.tenantId)
            verify(tenantRepository).findTenantById(0L)
        }

        @Test
        fun `查询不存在返回 null`() {
            whenever(repository.findByUuid("missing")).thenReturn(null)
            assertNull(service.getByUuid("missing"))
        }

        @Test
        fun `分页查询返回 Resp 并按去重内部 id 解析租户 uuid`() {
            whenever(
                repository.pageByFilter(1L, null, AgentTemplateRsqlFilterAdapter.DEFAULT_SORT, 1L, 20L)
            ).thenReturn(PageResult.of(listOf(entity(roleIds = "[5]")), 1L, 1L, 20L))
            whenever(tenantRepository.findTenantById(1L)).thenReturn(
                net.uiam.core.domain.entity.TenantEntity(uuid = "tenant-uuid")
            )

            val page = service.pageByFilter(filter = null, q = null, sort = null, pageNum = 1L, pageSize = 20L)

            assertEquals(1, page.data.size)
            assertEquals(code, page.data[0].code)
            assertEquals(listOf(5L), page.data[0].internalRoleIds)
            assertEquals(1, page.data[0].rolesCount)
            assertEquals("tenant-uuid", page.data[0].tenantId)
            assertEquals(1L, page.pagination.total)
        }
    }

    @Nested
    @DisplayName("更新（update，不改 code/version）")
    inner class Update {

        @Test
        fun `更新仅改治理元数据且 code_version_role_ids 保持不变`() {
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(
                entity(roleIds = "[11,22]", scopes = "[\"read:users\"]")
            )

            val resp = service.update(
                "tpl-uuid",
                AgentTemplateUpdateReq(
                    displayName = "数据导出 v2",
                    scopes = listOf("export:data"),
                    status = 0
                )
            )

            val captor = ArgumentCaptor.forClass(AgentTemplateEntity::class.java)
            verify(repository).update(captor.capture() ?: AgentTemplateEntity())

            // 版本化语义：code/version 刻意不可变，改版本走"新版本行"
            assertEquals(code, captor.value.code)
            assertEquals(version, captor.value.version)
            // role_ids 不在可更新字段内，原 JSON 文本原样保留
            assertEquals("[11,22]", captor.value.roleIds)
            // 治理元数据按请求更新
            assertEquals("数据导出 v2", captor.value.displayName)
            assertTrue(captor.value.scopes!!.contains("export:data"))
            assertEquals(0, captor.value.status)

            assertEquals("数据导出 v2", resp?.displayName)
            assertEquals(0, resp?.status)
            assertEquals(listOf(11L, 22L), resp?.internalRoleIds)
        }

        @Test
        fun `全空请求不覆盖任何字段`() {
            val original = entity(roleIds = "[11,22]")
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(original)

            service.update("tpl-uuid", AgentTemplateUpdateReq())

            val captor = ArgumentCaptor.forClass(AgentTemplateEntity::class.java)
            verify(repository).update(captor.capture() ?: AgentTemplateEntity())
            assertEquals("数据导出", captor.value.displayName)
            assertEquals(AgentTemplateEntity.RISK_MEDIUM, captor.value.riskLevel)
            assertEquals(1, captor.value.status)
        }

        @Test
        fun `更新不存在的模板抛 404 语义错误`() {
            whenever(repository.findByUuid("missing")).thenReturn(null)
            assertThrows<ProblemException> {
                service.update("missing", AgentTemplateUpdateReq(displayName = "x"))
            }
            verify(repository, never()).update(anyEntity())
        }

        @Test
        fun `更新系统内置模板抛 OPERATION_NOT_ALLOWED 且仓储不被调用`() {
            // 读查找返回 tenant_id=0 行（读路径含系统模板），但写仅限所属租户
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(entity(tenantId = 0L))

            val ex = assertThrows<ProblemException> {
                service.update("tpl-uuid", AgentTemplateUpdateReq(displayName = "x"))
            }

            assertEquals(ErrorCodeEnum.OPERATION_NOT_ALLOWED.problemCode, ex.code)
            assertTrue(ex.message!!.contains("租户不可修改系统内置模板"))
            verify(repository, never()).update(anyEntity())
        }
    }

    @Nested
    @DisplayName("删除（delete，引用保护）")
    inner class Delete {

        @Test
        fun `被 Agent 引用的模板删除被拒绝且错误码为 40911`() {
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(entity())
            whenever(repository.countActiveReferences(99L)).thenReturn(2)

            val ex = assertThrows<ProblemException> { service.delete("tpl-uuid") }

            assertEquals(ErrorCodeEnum.AGENT_TEMPLATE_IN_USE.problemCode, ex.code)
            assertTrue(ex.message!!.contains("禁止删除"))
            verify(repository, never()).softDelete(99L, null)
        }

        @Test
        fun `未被引用的模板软删除成功`() {
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(entity())
            whenever(repository.countActiveReferences(99L)).thenReturn(0)

            val deleted = service.delete("tpl-uuid")

            assertEquals(true, deleted)
            verify(repository).softDelete(99L, null)
        }

        @Test
        fun `删除不存在的模板返回 false`() {
            whenever(repository.findByUuid("missing")).thenReturn(null)
            assertEquals(false, service.delete("missing"))
            verify(repository, never()).softDelete(99L, null)
        }

        @Test
        fun `删除系统内置模板抛 OPERATION_NOT_ALLOWED 且仓储不被调用`() {
            whenever(repository.findByUuid("tpl-uuid")).thenReturn(entity(tenantId = 0L))

            val ex = assertThrows<ProblemException> { service.delete("tpl-uuid") }

            assertEquals(ErrorCodeEnum.OPERATION_NOT_ALLOWED.problemCode, ex.code)
            assertTrue(ex.message!!.contains("租户不可修改系统内置模板"))
            verify(repository, never()).softDelete(99L, null)
        }
    }
}
