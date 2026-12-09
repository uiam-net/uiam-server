package net.uiam.core.service.impl.system

import org.jooq.DSLContext
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 租户数字员工配额（quota_agents）单测：
 *
 * - quota_agents = -1 无限制（且不触发计数查询）
 * - 未达上限可创建、达上限拒绝
 * - 租户不存在视为不可创建（同 USER 分支语义）
 * - checkQuotaOrThrow(AGENT) 配额已满时抛 QUOTA_EXCEEDED(40310)
 *
 * 活跃计数（jOOQ 直读 identity_agent_identities）经子类覆写注入桩数据，
 * 仓储走 plain Mockito，不连库 —— 同 TagToAttributeMigrationRunnerTest 惯用法。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
class TenantQuotaAgentTest {

    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val dsl: DSLContext = mock(DSLContext::class.java) // 计数经子类覆写，不会触达

    private val tenantId = 10L

    /** 桩服务：覆写 jOOQ 直读的 countActiveAgents 注入固定活跃数，并记录调用。 */
    private class StubbedTenantQuotaService(
        private val activeAgentsByTenant: Map<Long, Int>,
        tenantRepository: TenantRepository,
        membershipRepository: MembershipRepository,
        spaceService: ISpaceService,
        dsl: DSLContext,
    ) : TenantQuotaServiceImpl(
        tenantRepository = tenantRepository,
        membershipRepository = membershipRepository,
        spaceService = spaceService,
        dsl = dsl,
    ) {
        val countCalls = mutableListOf<Long>()

        override fun countActiveAgents(tenantId: Long): Int {
            countCalls += tenantId
            return activeAgentsByTenant[tenantId] ?: 0
        }
    }

    private fun service(quotaAgents: Int, activeAgents: Int = 0): StubbedTenantQuotaService {
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(
            TenantEntity(id = tenantId, quotaAgents = quotaAgents)
        )
        return StubbedTenantQuotaService(
            activeAgentsByTenant = mapOf(tenantId to activeAgents),
            tenantRepository = tenantRepository,
            membershipRepository = membershipRepository,
            spaceService = spaceService,
            dsl = dsl,
        )
    }

    // ================================ canCreateAgent ================================

    @Test
    fun `quota -1 is unlimited and skips counting`() {
        val service = service(quotaAgents = -1, activeAgents = 999)

        assertTrue(service.canCreateAgent(tenantId), "-1 = 不限制")
        assertTrue(service.countCalls.isEmpty(), "无限制时不应触发计数查询")
    }

    @Test
    fun `quota 1 with 0 active agents allows creation`() {
        val service = service(quotaAgents = 1, activeAgents = 0)

        assertTrue(service.canCreateAgent(tenantId))
        assertEquals(listOf(tenantId), service.countCalls, "未无限配额时按活跃计数判断")
    }

    @Test
    fun `quota 1 with 1 active agent denies creation`() {
        val service = service(quotaAgents = 1, activeAgents = 1)

        assertFalse(service.canCreateAgent(tenantId), "已到上限（1/1）")
    }

    @Test
    fun `missing tenant denies creation`() {
        `when`(tenantRepository.findTenantById(404L)).thenReturn(null)
        val service = StubbedTenantQuotaService(
            activeAgentsByTenant = emptyMap(),
            tenantRepository = tenantRepository,
            membershipRepository = membershipRepository,
            spaceService = spaceService,
            dsl = dsl,
        )

        assertFalse(service.canCreateAgent(404L), "租户不存在视为不可创建（同 USER 分支）")
    }

    // ================================ checkQuotaOrThrow(AGENT) ================================

    @Test
    fun `checkQuotaOrThrow agent throws QUOTA_EXCEEDED when full`() {
        val service = service(quotaAgents = 1, activeAgents = 1)

        val exception = assertThrows<ProblemException> {
            service.checkQuotaOrThrow(tenantId, TenantQuotaTypeEnum.AGENT)
        }
        assertEquals(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, exception.code)
    }

    @Test
    fun `checkQuotaOrThrow agent passes when under quota`() {
        val service = service(quotaAgents = 2, activeAgents = 1)

        service.checkQuotaOrThrow(tenantId, TenantQuotaTypeEnum.AGENT) // 不应抛出
    }
}
