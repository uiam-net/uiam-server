package net.uiam.authz.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.service.impl.AccessRequestService
import net.uiam.core.context.RequestContext
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * /admv1/access-requests 列表参数契约（统一查询标准迁移）：
 * legacy status 并入标准 filter 且保留迁移前的大小写归一口径；q/filter/sort 直传服务层。
 */
class AccessRequestControllerTest {

    private val service = Mockito.mock(AccessRequestService::class.java)
    private val controller = AccessRequestController(service)

    @BeforeEach
    fun setUp() {
        RequestContext.setTenantId(7L)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    @Test
    fun `legacy status merges into filter with uppercase normalization`() {
        Mockito.`when`(
            service.pageForTenant(
                Mockito.eq(7L), Mockito.isNull(), Mockito.eq("status==PENDING"), Mockito.isNull(),
                Mockito.eq(1L), Mockito.eq(20L)
            )
        ).thenReturn(PageResult.of(emptyList<AccessRequestResp>(), 0L, 1L, 20L))

        controller.list(q = null, filter = null, sort = null, page = 1L, size = 20L, status = " pending ")

        Mockito.verify(service).pageForTenant(
            Mockito.eq(7L), Mockito.isNull(), Mockito.eq("status==PENDING"), Mockito.isNull(),
            Mockito.eq(1L), Mockito.eq(20L)
        )
    }

    @Test
    fun `standard q filter sort pass through untouched`() {
        Mockito.`when`(
            service.pageForTenant(
                Mockito.eq(7L), Mockito.eq("alice"), Mockito.eq("role_code==ops"), Mockito.eq("-created_at"),
                Mockito.eq(2L), Mockito.eq(10L)
            )
        ).thenReturn(PageResult.of(emptyList<AccessRequestResp>(), 0L, 2L, 10L))

        controller.list(q = "alice", filter = "role_code==ops", sort = "-created_at", page = 2L, size = 10L, status = null)

        Mockito.verify(service).pageForTenant(
            Mockito.eq(7L), Mockito.eq("alice"), Mockito.eq("role_code==ops"), Mockito.eq("-created_at"),
            Mockito.eq(2L), Mockito.eq(10L)
        )
    }
}
