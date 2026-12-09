package net.uiam.agent.security

import org.jooq.DSLContext
import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.jooq.tools.jdbc.MockConnection
import org.jooq.tools.jdbc.MockDataProvider
import org.jooq.tools.jdbc.MockExecuteContext
import org.jooq.tools.jdbc.MockResult
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import net.uiam.db.tables.TenantTenants

/**
 * DecisionProperties.resolveIndicator 最长前缀匹配 +
 * TenantRefResolver：tenant_id → uuid 的 TTL 缓存语义（UUID-only 契约注入头）。
 */
class TenantRefResolverTest {

    /** 对 tenant_tenants 的 SELECT 记次数；返回固定 uuid（null = 空结果）。 */
    private class CountingTenantProvider(private val uuid: String?) : MockDataProvider {
        var selectCount = 0
            private set

        override fun execute(ctx: MockExecuteContext): Array<MockResult> {
            val sql = ctx.sql().lowercase()
            if (sql.contains("tenant_tenants")) {
                selectCount++
                val result = DSL.using(SQLDialect.MYSQL).newResult(TenantTenants.TENANT_TENANTS.UUID)
                uuid?.let {
                    DSL.using(SQLDialect.MYSQL)
                        .newRecord(TenantTenants.TENANT_TENANTS.UUID)
                        .apply { set(TenantTenants.TENANT_TENANTS.UUID, it) }
                        .let(result::add)
                }
                return arrayOf(MockResult(if (uuid == null) 0 else 1, result))
            }
            return arrayOf(MockResult(0, null))
        }
    }

    private fun dslContextWith(provider: CountingTenantProvider): DSLContext =
        DSL.using(MockConnection(provider), SQLDialect.MYSQL)

    // ========== TenantRefResolver：TTL 缓存 ==========

    @Test
    fun `uuid is cached within ttl`() {
        val provider = CountingTenantProvider(uuid = "01980000-0000-7000-8000-000000000001")
        val resolver = TenantRefResolver(dslContextWith(provider), DecisionProperties())

        val first = resolver.uuidOf(1L)
        val second = resolver.uuidOf(1L)

        assertEquals(first, second)
        assertEquals(1, provider.selectCount) // TTL 内第二次命中缓存，provider 仅被查询 1 次
    }

    @Test
    fun `unknown tenant yields null without caching failure forever`() {
        val provider = CountingTenantProvider(uuid = null)
        // ttl=0 → 每次调用缓存必过期，证明失败不会被永久缓存（过期后会重查）
        val resolver = TenantRefResolver(
            dslContextWith(provider),
            DecisionProperties(tenantCacheTtlSeconds = 0)
        )

        assertNull(resolver.uuidOf(999L))
        assertNull(resolver.uuidOf(999L))
        assertEquals(2, provider.selectCount) // 两次都穿透到 DB，失败缓存不永久
    }

    @Test
    fun `unknown tenant result is also cached within ttl`() {
        val provider = CountingTenantProvider(uuid = null)
        val resolver = TenantRefResolver(dslContextWith(provider), DecisionProperties())

        assertNull(resolver.uuidOf(999L))
        assertNull(resolver.uuidOf(999L))
        assertEquals(1, provider.selectCount) // TTL 内失败同样被缓存，避免打穿 DB
    }

    // ========== DecisionProperties.resolveIndicator：最长前缀 ==========

    @Test
    fun `resolveIndicator hits and returns mapped value`() {
        val props = DecisionProperties(resourceMappings = mapOf("/v1/mcp" to "uiam-mcp"))
        assertEquals("uiam-mcp", props.resolveIndicator("/v1/mcp/tools/list"))
        assertEquals("uiam-mcp", props.resolveIndicator("/v1/mcp")) // 精确命中也是前缀命中
    }

    @Test
    fun `resolveIndicator prefers longest prefix`() {
        val props = DecisionProperties(
            resourceMappings = mapOf(
                "/v1" to "short-indicator",
                "/v1/mcp" to "long-indicator"
            )
        )
        assertEquals("long-indicator", props.resolveIndicator("/v1/mcp/call"))
        assertEquals("short-indicator", props.resolveIndicator("/v1/other"))
    }

    @Test
    fun `resolveIndicator misses return null`() {
        val props = DecisionProperties(resourceMappings = mapOf("/v1/mcp" to "uiam-mcp"))
        assertNull(props.resolveIndicator("/v1/other"))
        assertNull(props.resolveIndicator("/v1/mc")) // 比 key 更短的路径，不构成前缀命中
        assertNull(DecisionProperties().resolveIndicator("/v1/mcp")) // 空映射 → null
    }
}
