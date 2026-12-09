package net.uiam.authn.flow.store

import java.time.Duration
import java.time.Instant
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class InMemoryFlowSessionStoreTest {

    private fun state(token: String) = FlowSessionState(
        flowToken = token, flowInternalId = 1L, flowSlug = "default-authentication", designation = "AUTHENTICATION",
        tenantInternalId = null, tenantCode = null, tenantName = null, spaceInternalId = null,
        appClientId = null, appUuid = null, clientIp = "127.0.0.1", userAgent = "test",
        currentBindingUuid = "b1", hardExpiresAt = Instant.now().plus(Duration.ofMinutes(60)),
    )

    @Test
    fun `create then load returns state and delete makes it gone`() {
        val store = InMemoryFlowSessionStore()
        store.create(state("t1"), Duration.ofMinutes(15))
        assertEquals("t1", store.load("t1")?.flowToken)
        store.delete("t1")
        assertNull(store.load("t1"))
    }

    @Test
    fun `save overwrites mutations`() {
        val store = InMemoryFlowSessionStore()
        val s = state("t2")
        store.create(s, Duration.ofMinutes(15))
        s.passedEvidence.add("PASSWORD_PASSED")
        store.save(s, Duration.ofMinutes(15))
        assertEquals(setOf("PASSWORD_PASSED"), store.load("t2")?.passedEvidence?.toSet())
    }

    @Test
    fun `unknown token loads null`() = assertNull(InMemoryFlowSessionStore().load("nope"))
}
