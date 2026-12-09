package net.uiam.server.config.tenant

import org.jooq.Configuration
import org.jooq.impl.DefaultConfiguration
import org.jooq.impl.DSL
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertDoesNotThrow
import org.junit.jupiter.api.assertThrows
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runAsSystem
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.db.tables.IdentityMemberships
import net.uiam.db.tables.TenantTenants
import kotlin.test.assertEquals

/**
 * [TenantScopeVisitListener] 测试。
 *
 * 这是 P0 多租户过滤方案最关键的回归保护——验证 VisitListener 能正确识别
 * "查询租户隔离表但 WHERE 缺 tenant_id 谓词"的情况，并按模式（LOG/THROW）响应。
 *
 * 测试用真实的 jOOQ DSL + 生成的 Tables 构造查询，让 VisitListener 遍历真实 AST，
 * 而非 mock——因为 mock 无法暴露 jOOQ Clause/QueryPart 的真实结构。
 *
 * @author UIAM Team
 */
@DisplayName("TenantScopeVisitListener")
class TenantScopeVisitListenerTest {

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

    /**
     * 构造一个挂了 [TenantScopeVisitListener] 的 DSLContext，不连真实数据库。
     *
     * 关键：用 VisitListenerProvider 让每次查询取新 listener 实例，避免内部状态
     * （QueryScopeStack）跨查询泄漏——和生产配置 [JooqTenantIsolationConfig] 一致。
     */
    private fun dslWith(mode: TenantFilterMode): org.jooq.DSLContext {
        val config: Configuration = DefaultConfiguration().derive()
        config.set(org.jooq.VisitListenerProvider { TenantScopeVisitListener(mode) })
        return DSL.using(config)
    }

    @Nested
    @DisplayName("THROW 模式 — fail-closed")
    inner class ThrowMode {

        @Test
        fun `查询租户隔离表且 WHERE 未带 tenant_id 谓词时抛 TenantFilterViolationException`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            // select from identity_memberships where id = 1（无 tenant_id）
            // 注意：SELECT 列表里会出现 tenant_id 列引用，但那不是 WHERE 谓词
            val query = dsl.select().from(t).where(t.ID.eq(1L))

            val ex = assertThrows<TenantFilterViolationException> {
                // .sql 触发 SQL 渲染与 VisitListener 遍历
                query.sql
            }
            assertEquals("identity_memberships", ex.tables.first())
        }

        @Test
        fun `查询租户隔离表且 WHERE 带 tenant_id 谓词时不抛异常`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            assertDoesNotThrow {
                dsl.select().from(t).where(t.TENANT_ID.eq(100L).and(t.USERNAME.eq("x"))).sql
            }
        }

        @Test
        fun `查询租户隔离表且 WHERE 带 space_id 谓词时也不抛异常`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            // 只带 space_id 不带 tenant_id 也算通过（listener 不区分字段语义）
            assertDoesNotThrow {
                dsl.select().from(t).where(t.SPACE_ID.eq(1L)).sql
            }
        }

        @Test
        fun `查询全局表（tenant_tenants）时永远不抛异常`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = TenantTenants.TENANT_TENANTS

            assertDoesNotThrow {
                dsl.select().from(t).where(t.CODE.eq("acme")).sql
            }
        }

        @Test
        fun `bypass - 系统租户下不校验`() {
            RequestContext.setTenant(0L, RequestContext.SYSTEM_TENANT_CODE)
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            assertDoesNotThrow {
                dsl.select().from(t).where(t.ID.eq(1L)).sql
            }
        }

        @Test
        fun `bypass - runWithoutTenantFilter 块内不校验`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            runWithoutTenantFilter {
                assertDoesNotThrow {
                    dsl.select().from(t).where(t.ID.eq(1L)).sql
                }
            }
        }

        @Test
        fun `bypass - 无 RequestContext 时（bootstrap）不校验`() {
            RequestContext.clear()
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            // bootstrap 场景：SystemInitService 等无 RequestContext，不应被拦
            assertDoesNotThrow {
                dsl.select().from(t).where(t.ID.eq(1L)).sql
            }
        }

        @Test
        fun `bypass - runAsSystem 块内不校验`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_THROW)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            runAsSystem(tenantId = 0L) {
                assertDoesNotThrow {
                    dsl.select().from(t).where(t.ID.eq(1L)).sql
                }
            }
        }
    }

    @Nested
    @DisplayName("LOG 模式 — 仅记录不阻断")
    inner class LogMode {

        @Test
        fun `查询租户隔离表且 WHERE 未带 tenant_id 谓词时不抛异常（只记 warn）`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_LOG)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            // LOG 模式：即使违规也不抛
            assertDoesNotThrow {
                dsl.select().from(t).where(t.ID.eq(1L)).sql
            }
        }

        @Test
        fun `LOG 模式下带 tenant_id 谓词正常`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DETECT_LOG)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            assertDoesNotThrow {
                dsl.select().from(t).where(t.TENANT_ID.eq(100L)).sql
            }
        }
    }

    @Nested
    @DisplayName("DISABLED 模式 — 完全不校验")
    inner class DisabledMode {

        @Test
        fun `DISABLED 模式下任何查询都不抛异常`() {
            RequestContext.setTenant(100L, "acme")
            val dsl = dslWith(TenantFilterMode.DISABLED)
            val t = IdentityMemberships.IDENTITY_MEMBERSHIPS

            assertDoesNotThrow {
                dsl.select().from(t).where(t.ID.eq(1L)).sql
            }
        }
    }

    @Nested
    @DisplayName("TenantFilterMode.fromString")
    inner class ModeParsing {

        @Test
        fun `大写小写都能解析`() {
            assertEquals(TenantFilterMode.DETECT_THROW, TenantFilterMode.fromString("DETECT_THROW"))
            assertEquals(TenantFilterMode.DETECT_THROW, TenantFilterMode.fromString("detect_throw"))
            assertEquals(TenantFilterMode.DETECT_THROW, TenantFilterMode.fromString("throw"))
            assertEquals(TenantFilterMode.DETECT_THROW, TenantFilterMode.fromString("strict"))
        }

        @Test
        fun `disabled 的各种写法`() {
            assertEquals(TenantFilterMode.DISABLED, TenantFilterMode.fromString("disabled"))
            assertEquals(TenantFilterMode.DISABLED, TenantFilterMode.fromString("off"))
            assertEquals(TenantFilterMode.DISABLED, TenantFilterMode.fromString("false"))
        }

        @Test
        fun `null 和空串默认 DETECT_LOG`() {
            assertEquals(TenantFilterMode.DETECT_LOG, TenantFilterMode.fromString(null))
            assertEquals(TenantFilterMode.DETECT_LOG, TenantFilterMode.fromString(""))
        }

        @Test
        fun `未知值安全回退到 DETECT_LOG`() {
            assertEquals(TenantFilterMode.DETECT_LOG, TenantFilterMode.fromString("garbage"))
        }
    }

    @Nested
    @DisplayName("TenantFilterProperties.resolvedMode")
    inner class PropertiesResolution {

        @Test
        fun `enabled=false 时强制 DISABLED，无论 mode 设置`() {
            val props = TenantFilterProperties(enabled = false, mode = TenantFilterMode.DETECT_THROW)
            assertEquals(TenantFilterMode.DISABLED, props.resolvedMode())
        }

        @Test
        fun `enabled=true 时使用 mode`() {
            val props = TenantFilterProperties(enabled = true, mode = TenantFilterMode.DETECT_THROW)
            assertEquals(TenantFilterMode.DETECT_THROW, props.resolvedMode())
        }

        @Test
        fun `默认值是 DETECT_LOG + enabled`() {
            val props = TenantFilterProperties()
            assertEquals(TenantFilterMode.DETECT_LOG, props.resolvedMode())
        }
    }
}
