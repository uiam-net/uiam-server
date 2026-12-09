package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authn.domain.resp.ScopeResp
import net.uiam.authn.service.IScopeAdminService
import net.uiam.core.context.UserContext
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * /admv1/scopes 列表参数契约（统一查询标准迁移）：
 * legacy keyword 回退为 q（标准参数优先）、legacy status 并入标准 filter；q/filter/sort 直传服务层。
 */
class ScopeControllerTest {

    private val service = Mockito.mock(IScopeAdminService::class.java)
    private val controller = ScopeController(service)

    @BeforeEach
    fun setUp() {
        UserContext.set(UserContext(tenantId = 10L))
    }

    @AfterEach
    fun tearDown() {
        UserContext.clear()
    }

    @Test
    fun `legacy keyword falls back to q and legacy status merges into filter`() {
        Mockito.`when`(
            service.page(
                Mockito.eq(10L), Mockito.eq("crm"), Mockito.eq("status==1"), Mockito.isNull(),
                Mockito.eq(1L), Mockito.eq(20L)
            )
        ).thenReturn(PageResult.of(emptyList<ScopeResp>(), 0L, 1L, 20L))

        controller.page(q = null, filter = null, sort = null, page = 1L, size = 20L, keyword = "crm", status = 1)

        Mockito.verify(service).page(
            Mockito.eq(10L), Mockito.eq("crm"), Mockito.eq("status==1"), Mockito.isNull(),
            Mockito.eq(1L), Mockito.eq(20L)
        )
    }

    @Test
    fun `standard q filter sort take precedence over legacy params`() {
        Mockito.`when`(
            service.page(
                Mockito.eq(10L), Mockito.eq("crm"), Mockito.eq("status==1"), Mockito.eq("code"),
                Mockito.eq(2L), Mockito.eq(10L)
            )
        ).thenReturn(PageResult.of(emptyList<ScopeResp>(), 0L, 2L, 10L))

        controller.page(q = "crm", filter = "status==1", sort = "code", page = 2L, size = 10L, keyword = "ignored", status = null)

        Mockito.verify(service).page(
            Mockito.eq(10L), Mockito.eq("crm"), Mockito.eq("status==1"), Mockito.eq("code"),
            Mockito.eq(2L), Mockito.eq(10L)
        )
    }
}
