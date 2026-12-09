package net.uiam.audit.job

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.audit.domain.entity.RiskProfileEntity
import net.uiam.audit.repository.RiskProfileRepository
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.audit.service.impl.ToxicPermissionCombinationService

/**
 * 风险画像重算 handler 单测（原 boot RiskProfileRecalculationJobTest 等价重写）：
 * 游标翻批、单成员失败不中断、开关关闭跳过。
 */
class RiskProfileRecalculationJobHandlerTest {

    private val riskProfileRepository = Mockito.mock(RiskProfileRepository::class.java)
    private val toxicService = Mockito.mock(ToxicPermissionCombinationService::class.java)
    private val riskProfileService = Mockito.mock(RiskProfileService::class.java)

    private fun handler(enabled: Boolean = true) =
        RiskProfileRecalculationJobHandler(riskProfileRepository, toxicService, riskProfileService, enabled)

    private fun profile(id: Long, membershipId: Long) = RiskProfileEntity(
        id = id, tenantId = 7L, membershipId = membershipId, username = "u$membershipId",
    )

    @Test
    fun `开关关闭直接跳过`() {
        assertEquals("skipped=risk-profiling-disabled", handler(enabled = false).execute(null))
        Mockito.verifyNoInteractions(riskProfileRepository)
    }

    @Test
    fun `游标翻批全量重算`() {
        Mockito.`when`(riskProfileRepository.listBatch(Mockito.anyLong(), Mockito.anyInt()))
            .thenReturn(listOf(profile(1, 11), profile(2, 12)))
            .thenReturn(listOf(profile(3, 13)))
            .thenReturn(emptyList())

        val result = handler().execute(null)

        assertEquals("processed=3 failed=0", result)
        Mockito.verify(riskProfileRepository).listBatch(0, 200)
        Mockito.verify(riskProfileRepository).listBatch(2, 200)
        Mockito.verify(riskProfileRepository).listBatch(3, 200)
    }

    @Test
    fun `单成员重算失败不中断`() {
        Mockito.`when`(riskProfileRepository.listBatch(Mockito.anyLong(), Mockito.anyInt()))
            .thenReturn(listOf(profile(1, 11), profile(2, 12)))
            .thenReturn(emptyList())
        Mockito.doThrow(RuntimeException("score boom"))
            .`when`(toxicService).evaluateMembership(Mockito.eq(7L), Mockito.eq(12L), Mockito.anyString())

        val result = handler().execute(null)

        assertEquals("processed=1 failed=1", result)
    }
}
