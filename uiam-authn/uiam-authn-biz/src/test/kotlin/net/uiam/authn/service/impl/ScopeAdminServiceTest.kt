package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.any
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.ScopeEntity
import net.uiam.authn.domain.req.ScopeCreateReq
import net.uiam.authn.domain.req.ScopeUpdateReq
import net.uiam.authn.repository.ScopeRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * Scope 目录管理契约（integration-scenarios 038/054）：
 * 注册冲突拒绝、平台预置只读、启停语义（停用后新引用被拒的目录侧前提）、
 * 以及应用注册侧 allowed_scopes 引用校验（未注册/停用 → 400）。
 */
class ScopeAdminServiceTest {

    private val scopeRepository = mock(ScopeRepository::class.java)
    private lateinit var service: ScopeAdminServiceImpl

    @BeforeEach
    fun setUp() {
        service = ScopeAdminServiceImpl(scopeRepository)
    }

    @Test
    fun `create registers tenant scope and echoes resp`() {
        `when`(scopeRepository.findByCode("crm.read", 10L)).thenReturn(null)
        `when`(scopeRepository.insert(any(ScopeEntity::class.java) ?: ScopeEntity())).thenReturn(1)

        val resp = service.create(10L, ScopeCreateReq(code = "crm.read", name = "CRM 只读", description = "读取客户数据"))

        assertEquals("crm.read", resp.code)
        assertEquals("ENABLED", resp.status)
        assertFalse(resp.platform, "租户自建 scope 不是平台预置")
        val captor = ArgumentCaptor.forClass(ScopeEntity::class.java)
        verify(scopeRepository).insert(captor.capture() ?: ScopeEntity())
        assertEquals(10L, captor.value!!.tenantId)
    }

    @Test
    fun `create rejects duplicate code including platform presets`() {
        // 平台预置 crm.read（tenant 0）对租户可见 → 注册同名冲突
        `when`(scopeRepository.findByCode("crm.read", 10L)).thenReturn(
            ScopeEntity(id = 1L, uuid = "u", tenantId = 0L, code = "crm.read", name = "CRM 只读")
        )
        assertThrows(ProblemException::class.java) {
            service.create(10L, ScopeCreateReq(code = "crm.read", name = "CRM 只读"))
        }
    }

    @Test
    fun `mutate platform preset scope is rejected`() {
        `when`(scopeRepository.findByUuid("scope-uuid", 10L)).thenReturn(
            ScopeEntity(id = 1L, uuid = "scope-uuid", tenantId = 0L, code = "openid", name = "OIDC")
        )
        assertThrows(ProblemException::class.java) {
            service.update(10L, "scope-uuid", ScopeUpdateReq(name = "hack"))
        }
        assertThrows(ProblemException::class.java) {
            service.deactivate(10L, "scope-uuid")
        }
    }

    @Test
    fun `deactivate then activate flips status`() {
        `when`(scopeRepository.findByUuid("scope-uuid", 10L)).thenReturn(
            ScopeEntity(id = 1L, uuid = "scope-uuid", tenantId = 10L, code = "crm.read", name = "CRM 只读")
        )
        `when`(scopeRepository.update(any(ScopeEntity::class.java) ?: ScopeEntity())).thenReturn(1)

        val deactivated = service.deactivate(10L, "scope-uuid")
        assertEquals("DISABLED", deactivated.status)

        val activated = service.activate(10L, "scope-uuid")
        assertEquals("ENABLED", activated.status)
    }



    @Test
    fun `page includes platform presets via repository visibility`() {
        `when`(
            scopeRepository.pageByFilter(
                org.mockito.ArgumentMatchers.eq(10L),
                org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.any<List<org.jooq.SortField<*>>>() ?: emptyList(),
                org.mockito.ArgumentMatchers.eq(1L),
                org.mockito.ArgumentMatchers.eq(20L)
            )
        ).thenReturn(
            PageResult.of(
                listOf(ScopeEntity(id = 1L, uuid = "u1", tenantId = 0L, code = "openid", name = "OIDC")),
                1L, 1L, 20L
            )
        )
        val page = service.page(10L, q = null, filter = null, sort = null, pageNum = 1, pageSize = 20)
        assertEquals(1, page.data.size)
        assertTrue(page.data[0].platform, "tenant 0 预置行 Resp.platform = true")
    }
}
