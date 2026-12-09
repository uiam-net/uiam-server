package net.uiam.authz.service.impl

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.req.RoleChangeImpactReq
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.authz.service.IRoleService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmChatResponse
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.authz.domain.entity.PermissionEntity
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 角色变更影响服务单测（纯 Mockito，不连库、不打真实 LLM）。
 *
 * 覆盖：AI 开关门禁、diff 方向、持有人数、目录名称解析、NO_CHANGE 短路、
 * prompt 内容、失败重试一次后放弃。
 */
class RoleChangeImpactServiceTest {

    private val roleRepository: RoleRepository = mock(RoleRepository::class.java)
    private val roleService: IRoleService = mock(IRoleService::class.java)
    private val subjectRoleRepository: SubjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val permissionRepository: PermissionRepository = mock(PermissionRepository::class.java)
    private val llmChatClient: LlmChatClient = mock(LlmChatClient::class.java)

    private val props = LlmProperties(enabled = true, apiKey = "test-key")
    private val service = RoleChangeImpactService(
        roleRepository = roleRepository,
        roleService = roleService,
        subjectRoleRepository = subjectRoleRepository,
        permissionRepository = permissionRepository,
        llmChatClient = llmChatClient,
        llmProperties = props
    )

    private val role = RoleEntity(id = 9L, uuid = "role-uuid", code = "finance_viewer", name = "财务查看")

    private val validLlmJson =
        """{"impact_summary":"新增审计日志查看与报表导出，移除删除用户。","risk_items":["新增导出能力需确认合规"]}"""

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(100L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun stubHappyPath() {
        `when`(roleRepository.findByUuid("role-uuid", 100L)).thenReturn(role)
        `when`(roleService.getPermissionsByRole(9L)).thenReturn(listOf("user:delete", "user:read"))
        `when`(subjectRoleRepository.countByRoleId(9L)).thenReturn(12)
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                PermissionEntity(uuid = "p-audit", code = "audit:log:read", name = "审计日志查看"),
                PermissionEntity(uuid = "p-export", code = "report:export", name = "报表导出"),
                PermissionEntity(uuid = "p-del", code = "user:delete", name = "删除用户"),
                PermissionEntity(uuid = "p-read", code = "user:read", name = "查看用户")
            )
        )
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse(validLlmJson))
    }

    // Mockito 5 any() 对引用类型返回 null —— 非空参数位置 elvis 占位（既定裁定）
    private fun anyRequest(): LlmChatRequest = org.mockito.Mockito.any() ?: LlmChatRequest(system = "", user = "")

    @Test
    fun `disabled llm throws ai not configured without calling llm`() {
        val disabled = RoleChangeImpactService(
            roleRepository = roleRepository,
            roleService = roleService,
            subjectRoleRepository = subjectRoleRepository,
            permissionRepository = permissionRepository,
            llmChatClient = llmChatClient,
            llmProperties = LlmProperties(enabled = false, apiKey = "test-key")
        )

        val ex = assertThrows(ProblemException::class.java) {
            disabled.explain("role-uuid", RoleChangeImpactReq(permissionUuids = listOf("p-read")))
        }

        assertTrue(ex.message?.contains("AI 生成未启用") == true)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `unknown role propagates not found`() {
        `when`(roleRepository.findByUuid("missing", 100L)).thenReturn(null)

        assertThrows(ProblemException::class.java) {
            service.explain("missing", RoleChangeImpactReq())
        }
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `no diff short-circuits with NO_CHANGE and no llm call`() {
        `when`(roleRepository.findByUuid("role-uuid", 100L)).thenReturn(role)
        `when`(roleService.getPermissionsByRole(9L)).thenReturn(listOf("user:read", "user:delete"))
        `when`(subjectRoleRepository.countByRoleId(9L)).thenReturn(12)
        `when`(permissionRepository.findAllActive()).thenReturn(
            listOf(
                PermissionEntity(uuid = "p-del", code = "user:delete", name = "删除用户"),
                PermissionEntity(uuid = "p-read", code = "user:read", name = "查看用户")
            )
        )

        val resp = service.explain("role-uuid", RoleChangeImpactReq(permissionUuids = listOf("p-del", "p-read")))

        assertEquals(RoleChangeImpactService.STATUS_NO_CHANGE, resp.status)
        assertTrue(resp.impactSummary.contains("无变更"))
        assertEquals(12, resp.holderCount)
        verify(llmChatClient, never()).complete(anyRequest())
    }

    @Test
    fun `happy path returns sorted diff holder count and resolved names`() {
        stubHappyPath()

        val resp = service.explain(
            "role-uuid",
            RoleChangeImpactReq(permissionUuids = listOf("p-export", "p-read", "p-audit"))
        )

        assertEquals("role-uuid", resp.roleId)
        assertEquals("finance_viewer", resp.roleCode)
        assertEquals(12, resp.holderCount)
        assertEquals(listOf("audit:log:read", "report:export"), resp.added.map { it.code })
        assertEquals(listOf("审计日志查看", "报表导出"), resp.added.map { it.name })
        assertEquals(listOf("user:delete"), resp.removed.map { it.code })
        assertEquals("删除用户", resp.removed.single().name)
        assertTrue(resp.impactSummary.contains("审计日志查看"))
        assertEquals(RoleChangeImpactService.STATUS_GENERATED, resp.status)
    }

    @Test
    fun `unknown uuid dropped from candidate set`() {
        stubHappyPath()

        // ghost-uuid 不在权限目录 → 跳过；p-del 未出现在目标集 → 语义为移除
        val resp = service.explain("role-uuid", RoleChangeImpactReq(permissionUuids = listOf("p-read", "ghost-uuid")))

        assertTrue(resp.added.isEmpty())
        assertEquals(listOf("user:delete"), resp.removed.map { it.code })
        assertEquals(RoleChangeImpactService.STATUS_GENERATED, resp.status)
    }

    @Test
    fun `prompt carries role and diff facts`() {
        stubHappyPath()
        val captor = ArgumentCaptor.forClass(LlmChatRequest::class.java)
        `when`(llmChatClient.complete(captor.capture() ?: LlmChatRequest(system = "", user = "")))
            .thenReturn(LlmChatResponse(validLlmJson))

        service.explain("role-uuid", RoleChangeImpactReq(permissionUuids = listOf("p-read", "p-audit")))

        val prompt = captor.value.user
        assertTrue(prompt.contains("finance_viewer"))
        assertTrue(prompt.contains("\"holder_count\":12"))
        assertTrue(prompt.contains("audit:log:read"))
        assertTrue(prompt.contains("user:delete"))
        assertTrue(captor.value.system.contains("JSON"))
    }

    @Test
    fun `malformed llm output retried once then fails with ai generation failed`() {
        stubHappyPath()
        `when`(llmChatClient.complete(anyRequest())).thenReturn(LlmChatResponse("不是 JSON"))

        assertThrows(ProblemException::class.java) {
            service.explain("role-uuid", RoleChangeImpactReq(permissionUuids = listOf("p-read", "p-audit")))
        }
        verify(llmChatClient, times(2)).complete(anyRequest())
    }
}
