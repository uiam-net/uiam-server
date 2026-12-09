package net.uiam.authn.flow.store

import tools.jackson.databind.json.JsonMapper
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * [RedisFlowSessionStore] 的 value 序列化契约验证（不依赖 Redis 服务器）：
 * Redis 实现用 `JsonMapper.builder().findAndAddModules().build()` 把 [FlowSessionState]
 * 存为 JSON——这里证明该 mapper 能完整往返 Instant / Kotlin 可变集合 / 嵌套 TenantCandidate。
 */
class FlowSessionStateJsonRoundTripTest {

    private val mapper = JsonMapper.builder().findAndAddModules().build()

    @Test
    fun `state survives json round trip`() {
        val state = FlowSessionState(
            flowToken = "t3", flowInternalId = 9L, flowSlug = "default-authentication", designation = "AUTHENTICATION",
            tenantInternalId = 1L, tenantCode = "t-code", tenantName = "T", spaceInternalId = 2L,
            appClientId = "client", appUuid = "app-uuid", clientIp = "10.0.0.1", userAgent = "ua",
            currentBindingUuid = "b2", hardExpiresAt = Instant.parse("2026-09-19T00:00:00Z"),
            spaceUuid = "space-uuid-2", lockedTenantInternalId = 1L,
        )
        state.passedEvidence.add("PASSWORD_PASSED")
        state.identifiedMembershipInternalId = 6L
        state.identifiedUserInternalId = 7L
        state.tenantCandidates = listOf(TenantCandidate("a", "A", 11L))
        state.stageRetries["b2"] = 2

        val json = mapper.writeValueAsString(state)
        val restored = mapper.readValue(json, FlowSessionState::class.java)

        assertEquals(state, restored)
        assertEquals("space-uuid-2", restored.spaceUuid)
        assertEquals(1L, restored.lockedTenantInternalId)
        assertEquals(setOf("PASSWORD_PASSED"), restored.passedEvidence.toSet())
        assertEquals(TenantCandidate("a", "A", 11L), restored.tenantCandidates.single())
        assertEquals(2, restored.stageRetries["b2"])
        assertEquals(Instant.parse("2026-09-19T00:00:00Z"), restored.hardExpiresAt)
    }
}
