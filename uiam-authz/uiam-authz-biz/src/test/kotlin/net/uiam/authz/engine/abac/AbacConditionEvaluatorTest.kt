package net.uiam.authz.engine.abac

import java.time.OffsetDateTime
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.domain.model.SubjectDescriptor

/**
 * ABAC 条件求值器测试（多模型权限系统 Task 5）
 *
 * 关键面：subject/resource/env 三命名空间、MapAccessor 语法、
 * 恶意表达式 fail-closed、长度上限、非布尔结果。
 */
class AbacConditionEvaluatorTest {

    private val evaluator = AbacConditionEvaluator()

    private fun request(
        subjectAttrs: Map<String, Any?> = mapOf("department" to "finance"),
        resourceAttrs: Map<String, Any?> = mapOf("type" to "document"),
        env: Map<String, Any?> = mapOf("now" to OffsetDateTime.parse("2026-09-16T10:30:00+08:00")),
    ): AuthorizationRequest = AuthorizationRequest(
        tenantId = 1L,
        spaceId = 2L,
        subject = SubjectDescriptor(userId = 42L, attributes = subjectAttrs),
        action = "doc:read",
        resource = ResourceDescriptor(type = "document", uuid = "u-doc-1", attributes = resourceAttrs),
        environment = env,
    )

    // ================================ 正常求值 ================================

    @Test
    fun `map index syntax evaluates to true on hit`() {
        assertTrue(evaluator.evaluate("subject['department'] == 'finance'", request()))
    }

    @Test
    fun `map property syntax via MapAccessor`() {
        assertTrue(evaluator.evaluate("subject.department == 'finance'", request()))
        assertFalse(evaluator.evaluate("subject.department == 'it'", request()))
    }

    @Test
    fun `resource namespace access`() {
        assertTrue(evaluator.evaluate("resource.type == 'document'", request()))
        assertFalse(evaluator.evaluate("resource.type == 'spreadsheet'", request()))
    }

    @Test
    fun `env namespace with time comparisons`() {
        assertTrue(evaluator.evaluate("env.now.hour >= 9 && env.now.hour < 18", request()))
        assertFalse(evaluator.evaluate("env.now.hour >= 22", request()))
    }

    @Test
    fun `compound condition and and or`() {
        val req = request(
            subjectAttrs = mapOf("department" to "finance", "level" to 5),
        )
        assertTrue(evaluator.evaluate("subject.department == 'finance' && subject.level >= 3", req))
        assertFalse(evaluator.evaluate("subject.department == 'finance' && subject.level >= 6", req))
        assertTrue(evaluator.evaluate("subject.department == 'it' || subject.level == 5", req))
    }

    @Test
    fun `missing property evaluates to null`() {
        assertTrue(evaluator.evaluate("subject.missing == null", request()))
    }

    // ================================ fail-closed ================================

    @Test
    fun `type reference is rejected`() {
        assertFalse(evaluator.evaluate("T(java.lang.Runtime).getRuntime()", request()))
    }

    @Test
    fun `constructor invocation is rejected`() {
        assertFalse(evaluator.evaluate("new java.io.File('/etc/passwd')", request()))
    }

    @Test
    fun `bean reference is rejected`() {
        assertFalse(evaluator.evaluate("@policyRepository.findById(1)", request()))
    }

    @Test
    fun `oversized condition is rejected`() {
        val oversized = "a".repeat(AbacConditionEvaluator.MAX_LENGTH + 1)
        assertFalse(evaluator.evaluate(oversized, request()))
    }

    @Test
    fun `syntax error is rejected`() {
        assertFalse(evaluator.evaluate("subject.department ===", request()))
    }

    @Test
    fun `non-boolean result is rejected`() {
        assertFalse(evaluator.evaluate("subject.department", request()))
    }

    // ================================ validate ================================

    @Test
    fun `validate accepts legal expression`() {
        assertTrue(evaluator.validate("subject.department == 'finance'").isEmpty())
    }

    @Test
    fun `validate reports blank and syntax errors`() {
        assertTrue(evaluator.validate("").isNotEmpty())
        assertTrue(evaluator.validate("   ").isNotEmpty())
        assertTrue(evaluator.validate("subject.department ===").isNotEmpty())
        assertTrue(evaluator.validate("a".repeat(AbacConditionEvaluator.MAX_LENGTH + 1)).isNotEmpty())
    }
}
