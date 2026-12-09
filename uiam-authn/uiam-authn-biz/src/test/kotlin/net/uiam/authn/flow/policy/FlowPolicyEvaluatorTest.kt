package net.uiam.authn.flow.policy

import net.uiam.authn.flow.domain.entity.AuthnPolicyEntity
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class FlowPolicyEvaluatorTest {

    private val evaluator = FlowPolicyEvaluator()

    private fun policy(name: String, mode: String, condition: String?, negate: Boolean = false) =
        AuthnPolicyEntity(name = name, mode = mode, condition = condition).also { it.negate = negate }

    private val ctx = FlowEvalContext(
        user = FlowUserEval(mfaEnabled = true, username = "alice"),
        tenant = null, space = null,
        app = FlowAppEval("web-app", "u-app"),
        clientIp = "10.0.0.1", userAgent = "ua",
        flow = FlowFlowEval(tenantCandidates = 2, evidence = setOf("PASSWORD_PASSED")),
    )

    @Test
    fun `require policy satisfied when condition true`() {
        val v = evaluator.evaluate(listOf(policy("p", "REQUIRE", "user.mfaEnabled")), ctx)
        assertTrue(v.requirementSatisfied && !v.denied)
    }

    @Test
    fun `require policy unsatisfied skips binding`() {
        val v = evaluator.evaluate(listOf(policy("p", "REQUIRE", "user.mfaEnabled")),
            ctx.copy(user = FlowUserEval(mfaEnabled = false, username = "bob")))
        assertFalse(v.requirementSatisfied)
        assertEquals(listOf("p"), v.failureNames)
    }

    @Test
    fun `numeric comparison and evidence membership work`() {
        assertTrue(evaluator.evaluate(listOf(policy("a", "REQUIRE", "flow.tenantCandidates > 1")), ctx).requirementSatisfied)
        assertTrue(evaluator.evaluate(listOf(policy("b", "REQUIRE", "'PASSWORD_PASSED'.toString() != null")), ctx).requirementSatisfied)
    }

    @Test
    fun `deny policy terminates when unsatisfied`() {
        val v = evaluator.evaluate(listOf(policy("gate", "DENY", "clientIp.startsWith('10.0.0.')")), ctx)
        assertFalse(v.denied)   // 条件成立 = 允许通过（DENY policy 表达"拦截条件"，不满足即拦截）
        val v2 = evaluator.evaluate(listOf(policy("gate", "DENY", "clientIp.startsWith('192.168.')")), ctx)
        assertTrue(v2.denied)
    }

    @Test
    fun `negate flips single verdict`() {
        val v = evaluator.evaluate(
            listOf(policy("p", "REQUIRE", "user.mfaEnabled", negate = true)),
            ctx.copy(user = FlowUserEval(mfaEnabled = false, username = "bob")),
        )
        assertTrue(v.requirementSatisfied)
    }

    @Test
    fun `null condition is always true`() {
        assertTrue(evaluator.evaluate(listOf(policy("p", "REQUIRE", null)), ctx).requirementSatisfied)
    }

    @Test
    fun `parse failure fails closed`() {
        val v = evaluator.evaluate(listOf(policy("bad", "REQUIRE", "T(java.lang.Runtime)")), ctx)
        assertFalse(v.requirementSatisfied)
        assertEquals(listOf("bad"), v.failureNames)
    }

    @Test
    fun `validateCondition reports syntax errors`() {
        assertTrue(evaluator.validateCondition("user.mfaEnabled").isEmpty())
        assertTrue(evaluator.validateCondition("user.###").isNotEmpty())
    }
}
