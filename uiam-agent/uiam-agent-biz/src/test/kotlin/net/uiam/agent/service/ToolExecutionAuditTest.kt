package net.uiam.agent.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.AuditSubjectResolver

/**
 * tools/call 决策审计（对齐 spec K.1.2）：
 * 参数只落 SHA-256 摘要（不存明文）、摘要与键序无关、双主体字段映射、审计容忍匿名主体。
 */
class ToolExecutionAuditTest {

    @Test
    fun `arguments digest is 64 char lowercase hex`() {
        val digest = ToolExecutionService.argumentsDigest(mapOf("phone" to "13800138000"))

        assertEquals(64, digest!!.length)
        assertTrue(digest.all { it in "0123456789abcdef" })
    }

    @Test
    fun `arguments digest is key order independent`() {
        val a = ToolExecutionService.argumentsDigest(linkedMapOf("b" to 2, "a" to 1))
        val b = ToolExecutionService.argumentsDigest(linkedMapOf("a" to 1, "b" to 2))

        assertEquals(a, b)
    }

    @Test
    fun `null arguments digest is null`() {
        assertNull(ToolExecutionService.argumentsDigest(null))
    }

    @Test
    fun `audit entity maps tool call fields without plaintext args`() {
        val subject = AuditSubjectResolver.ResolvedAuditSubject(
            subjectType = "MACHINE",
            actorMembershipId = 9L,
            actorName = "agent-client",
            onBehalfOfId = null,
            onBehalfOfName = null,
            actChainJson = null
        )

        val entity = ToolExecutionService.buildToolCallAudit(
            name = "customer-tag-apply",
            arguments = mapOf("customer_uuid" to "u-1"),
            result = AuditResultEnum.FAILURE.code,
            errorMessage = "缺少工具权限: customer:write",
            durationMs = 42L,
            subject = subject
        )

        assertEquals("customer-tag-apply", entity.targetName)
        assertEquals("mcp_tool", entity.targetType)
        assertEquals(AuditTypeEnum.DATA.code, entity.auditType)
        assertEquals("mcp", entity.module)
        assertEquals("TOOL_CALL", entity.action)
        assertEquals(AuditResultEnum.FAILURE.code, entity.result)
        assertEquals("缺少工具权限: customer:write", entity.errorMessage)
        assertEquals(42L, entity.duration)
        assertEquals("MACHINE", entity.subjectType)
        assertEquals(9L, entity.userId)
        assertEquals("agent-client", entity.username)
        assertEquals("/mcp", entity.requestUrl)
        assertEquals("POST", entity.requestMethod)
        // 参数只允许摘要（64 位 hex），明文不得入库
        assertEquals(64, entity.requestBody!!.length)
        assertTrue(!entity.requestBody!!.contains("u-1"))
    }

    @Test
    fun `audit entity tolerates anonymous subject and null args`() {
        val entity = ToolExecutionService.buildToolCallAudit(
            name = "echo",
            arguments = null,
            result = AuditResultEnum.SUCCESS.code,
            errorMessage = null,
            durationMs = 1L,
            subject = null
        )

        assertNull(entity.userId)
        assertNull(entity.subjectType)
        assertNull(entity.requestBody)
        assertNull(entity.errorMessage)
        assertEquals(AuditResultEnum.SUCCESS.code, entity.result)
    }
}
