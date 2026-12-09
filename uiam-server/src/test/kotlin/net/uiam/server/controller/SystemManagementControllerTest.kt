package net.uiam.server.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.tracker.RedisLoginAttemptTracker
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantResolverService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * unlock-account 入参 uuid 化（2026-10-03 P0，UUID-only 外部契约规则）：
 * `tenantId` 请求参数一律收租户 uuid（String），服务端经 ITenantResolverService 解析
 * 内部 id 拼装 Redis 锁定键 `internalId:username`——键格式不变，存量锁定记录不受影响。
 */
class SystemManagementControllerTest {

    private val tracker: RedisLoginAttemptTracker = mock(RedisLoginAttemptTracker::class.java)
    private val tenantResolverService: ITenantResolverService = mock(ITenantResolverService::class.java)
    private val controller = SystemManagementController(tracker, tenantResolverService)

    @Test
    fun `unlock account resolves tenant uuid to internal identifier`() {
        val tenant = TenantResp().apply {
            id = "01971d83-86fa-72d7-84e2-111111111111"
            internalId = 42L
            code = "acme"
        }
        `when`(tenantResolverService.getTenantByUuid("01971d83-86fa-72d7-84e2-111111111111")).thenReturn(tenant)

        val result = controller.unlockAccount("01971d83-86fa-72d7-84e2-111111111111", "bob")

        assertEquals(true, result["success"])
        verify(tracker).unlock("42:bob")
    }

    @Test
    fun `unlock account rejects unknown tenant uuid`() {
        `when`(tenantResolverService.getTenantByUuid("01971d83-86fa-72d7-84e2-222222222222")).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            controller.unlockAccount("01971d83-86fa-72d7-84e2-222222222222", "bob")
        }

        assertTrue(ex.message!!.contains("租户不存在"))
        verify(tracker, never()).unlock("42:bob")
    }
}
