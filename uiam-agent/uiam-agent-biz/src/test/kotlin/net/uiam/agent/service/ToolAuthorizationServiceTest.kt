package net.uiam.agent.service

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.security.core.GrantedAuthority
import org.springframework.security.core.authority.SimpleGrantedAuthority
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.repository.AgentToolRepository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import java.time.Instant

/**
 * 工具级授权判定（spec §7）：租户内解析工具 + 状态校验 + required_permission 校验。
 *
 * 仓储用桩实现覆写 [AgentToolRepository.findByTenantAndName]（open class，无新增依赖）。
 */
class ToolAuthorizationServiceTest {

    private val noAuth: Collection<GrantedAuthority> = emptyList()

    /** 仓储桩：不触库，直接返回预置工具或 null（构造参数不会被桩用到）。 */
    private class StubToolRepository(private val tool: AgentToolEntity?) : AgentToolRepository(
        DSL.using(SQLDialect.MYSQL),
        SnowflakeIdGenerator(0, Instant.EPOCH)
    ) {
        override fun findByTenantAndName(tenantId: Long, name: String): AgentToolEntity? = tool
    }

    private fun service(tool: AgentToolEntity?) = ToolAuthorizationService(StubToolRepository(tool))

    private fun tool(
        name: String? = "weather",
        requiredPermission: String? = null,
        status: Int? = 1
    ): AgentToolEntity = AgentToolEntity(
        id = 1L,
        tenantId = 1L,
        name = name,
        requiredPermission = requiredPermission,
        status = status
    )

    @Test
    fun `missing tool is denied with TOOL_NOT_FOUND`() {
        val result = service(null).evaluate(1L, "weather", noAuth)

        val denied = result as ToolAuthorization.Denied
        assertEquals("TOOL_NOT_FOUND", denied.reason)
        assertEquals("工具不存在: weather", denied.message)
        assertNull(denied.requiredPermission)
    }

    @Test
    fun `disabled tool is denied with TOOL_DISABLED`() {
        val result = service(tool(requiredPermission = "order:read", status = 0))
            .evaluate(1L, "weather", noAuth)

        val denied = result as ToolAuthorization.Denied
        assertEquals("TOOL_DISABLED", denied.reason)
        assertEquals("工具已禁用或删除: weather", denied.message)
        assertEquals("order:read", denied.requiredPermission)
    }

    @Test
    fun `missing required permission is denied`() {
        val authorities = listOf<GrantedAuthority>(SimpleGrantedAuthority("PERM_other:read"))

        val result = service(tool(requiredPermission = "order:read"))
            .evaluate(1L, "weather", authorities)

        val denied = result as ToolAuthorization.Denied
        assertEquals("PERMISSION_DENIED", denied.reason)
        assertEquals("缺少工具权限: order:read", denied.message)
        assertEquals("order:read", denied.requiredPermission)
    }

    @Test
    fun `blank required permission allows any authenticated subject`() {
        val entity = tool(requiredPermission = null)

        val result = service(entity).evaluate(1L, "weather", noAuth)

        val allowed = result as ToolAuthorization.Allowed
        assertSame(entity, allowed.tool)
        // 空串/空白同样视为无权限要求（沿用原 isNullOrBlank 语义）
        assertTrue(
            service(tool(requiredPermission = "")).evaluate(1L, "weather", noAuth)
                is ToolAuthorization.Allowed
        )
        assertTrue(
            service(tool(requiredPermission = " ")).evaluate(1L, "weather", noAuth)
                is ToolAuthorization.Allowed
        )
    }

    @Test
    fun `matching PERM_ authority allows`() {
        val entity = tool(requiredPermission = "order:read")
        val authorities = listOf<GrantedAuthority>(SimpleGrantedAuthority("PERM_order:read"))

        val result = service(entity).evaluate(1L, "weather", authorities)

        val allowed = result as ToolAuthorization.Allowed
        assertSame(entity, allowed.tool)
    }
}
