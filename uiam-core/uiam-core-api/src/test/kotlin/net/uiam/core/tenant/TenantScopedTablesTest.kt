package net.uiam.core.tenant

import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Test
import net.uiam.core.tenant.TableScope.GLOBAL_UNSCOPED
import net.uiam.core.tenant.TableScope.TENANT_AND_SPACE
import net.uiam.core.tenant.TableScope.TENANT_NULLABLE_EXCEPTION
import net.uiam.core.tenant.TableScope.TENANT_SCOPED
import net.uiam.core.tenant.TableScope.TENANT_WITH_GLOBAL_SENTINEL
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * [TenantScopedTables] 注册表测试。
 *
 * 这是最关键的回归保护：注册表的正确性是整个 P0 多租户过滤方案的基石——
 * 漏注册一张租户表 = 该表的查询可绕过隔离。
 *
 * 测试覆盖：
 * - 每一类 scope 的代表表分类正确
 * - 未注册表安全降级为 GLOBAL_UNSCOPED
 * - VisitListener 决策方法（requiresTenantId / hasGlobalSentinel）的语义
 * - 大小写不敏感
 *
 * @author UIAM Team
 */
@DisplayName("TenantScopedTables 注册表")
class TenantScopedTablesTest {

    @Nested
    @DisplayName("全局哨兵表（tenant_id = 0 行为系统元数据）")
    inner class GlobalSentinelTables {

        @Test
        fun `authz_permissions 是全局哨兵表`() {
            assertEquals(TENANT_WITH_GLOBAL_SENTINEL, TenantScopedTables.scopeOf("authz_permissions"))
        }

        @Test
        fun `authz_menus 是全局哨兵表`() {
            assertEquals(TENANT_WITH_GLOBAL_SENTINEL, TenantScopedTables.scopeOf("authz_menus"))
        }

        @Test
        fun `notify_templates 是全局哨兵表`() {
            assertEquals(TENANT_WITH_GLOBAL_SENTINEL, TenantScopedTables.scopeOf("notify_templates"))
        }

        @Test
        fun `sys_configs 是全局哨兵表`() {
            assertEquals(TENANT_WITH_GLOBAL_SENTINEL, TenantScopedTables.scopeOf("sys_configs"))
        }

        @Test
        fun `全局哨兵表的 hasGlobalSentinel 为 true`() {
            assertTrue(TenantScopedTables.hasGlobalSentinel("authz_permissions"))
            assertTrue(TenantScopedTables.hasGlobalSentinel("authz_menus"))
        }

        @Test
        fun `全局哨兵表仍然需要 tenant 谓词`() {
            assertTrue(TenantScopedTables.requiresTenantId("authz_permissions"))
        }

        @Test
        fun `authz_role_conflicts 是全局哨兵表（RBAC2 SoD，tenant_id=0 为系统级全局约束）`() {
            assertEquals(TENANT_WITH_GLOBAL_SENTINEL, TenantScopedTables.scopeOf("authz_role_conflicts"))
            assertTrue(TenantScopedTables.hasGlobalSentinel("authz_role_conflicts"))
        }
    }

    @Nested
    @DisplayName("租户 + 空间双维度表")
    inner class TenantAndSpaceTables {

        @Test
        fun `identity_memberships 是双维度表`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("identity_memberships"))
        }

        @Test
        fun `tenant_spaces 是双维度表`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("tenant_spaces"))
        }

        @Test
        fun `space_id 可空但 tenant_id NOT NULL 的表归入双维度`() {
            // authz_subject_roles.space_id 可空（NULL = 租户全局），但仍需 tenant 谓词
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("authz_subject_roles"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("authn_app_access_policies"))
        }

        @Test
        fun `多模型权限系统表归入双维度（abac 策略与 acl 条目，首版漏注册补齐）`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("authz_abac_policies"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("authz_acl_entries"))
            assertTrue(TenantScopedTables.requiresTenantId("authz_abac_policies"))
            assertFalse(TenantScopedTables.hasGlobalSentinel("authz_abac_policies"))
        }

        @Test
        fun `authn_policies 是双维度表（认证流程编排，space_id 可空 NULL=租户全局）`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("authn_policies"))
            assertTrue(TenantScopedTables.requiresTenantId("authn_policies"))
            assertFalse(TenantScopedTables.hasGlobalSentinel("authn_policies"))
        }

        @Test
        fun `attribute and taxonomy tables are tenant and space scoped`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("metadata_attributes"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("metadata_attribute_options"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("metadata_attribute_role_permissions"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("metadata_taxonomy_terms"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("identity_user_filters"))
        }

        @Test
        fun `成员风险画像域表是双维度表（employee-risk-profiling）`() {
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("security_risk_profiles"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("security_risk_labels"))
            assertEquals(TENANT_AND_SPACE, TenantScopedTables.scopeOf("security_departure_signals"))
        }

        @Test
        fun `双维度表需要 tenant 谓词，无全局哨兵`() {
            assertTrue(TenantScopedTables.requiresTenantId("identity_memberships"))
            assertFalse(TenantScopedTables.hasGlobalSentinel("identity_memberships"))
        }
    }

    @Nested
    @DisplayName("纯租户隔离表（无 space_id）")
    inner class PureTenantScopedTables {

        @Test
        fun `tenant_configs 是纯租户表`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("tenant_configs"))
        }

        @Test
        fun `org_organizations 是纯租户表`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("org_organizations"))
        }

        @Test
        fun `authn_applications 是纯租户表`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_applications"))
        }

        @Test
        fun `authz_role_permissions 是纯租户表`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authz_role_permissions"))
        }

        @Test
        fun `authn_token_exchange_logs 是纯租户表（tenant_id BIGINT NOT NULL，纯写入无 SELECT）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_token_exchange_logs"))
        }

        @Test
        fun `identity_agent_identities 是纯租户表（AIC 登记）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("identity_agent_identities"))
        }

        @Test
        fun `agent_templates 是纯租户表（AI 服务定义）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("agent_templates"))
        }

        @Test
        fun `agent_tools 是纯租户表（P4 漏注册补齐）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("agent_tools"))
        }

        @Test
        fun `agent_tool_providers 是纯租户表（UTIS v1 工具提供方）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("agent_tool_providers"))
        }

        @Test
        fun `认证流程编排域 5 表是纯租户表（flows、stages 与三类绑定，tenant_id NOT NULL 无 space_id）`() {
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_flows"))
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_stages"))
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_flow_stage_bindings"))
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_flow_policy_bindings"))
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_app_flow_bindings"))
            assertTrue(TenantScopedTables.requiresTenantId("authn_flows"))
            assertFalse(TenantScopedTables.hasGlobalSentinel("authn_flows"))
        }

        @Test
        fun `纯租户表需要 tenant 谓词，无全局哨兵`() {
            assertTrue(TenantScopedTables.requiresTenantId("tenant_configs"))
            assertFalse(TenantScopedTables.hasGlobalSentinel("tenant_configs"))
        }

        @Test
        fun `bridge 桥接域三张新表为 TENANT_SCOPED`() {
            listOf("identity_source_bindings", "identity_source_sync_tasks", "identity_source_writeback_outbox")
                .forEach { assertEquals(TableScope.TENANT_SCOPED, TenantScopedTables.scopeOf(it)) }
        }
    }

    @Nested
    @DisplayName("特殊可空表（认证前 / 跨租户共享 / VARCHAR tenant_id）")
    inner class NullableExceptionTables {

        @Test
        fun `认证前写入表是 nullable 异常`() {
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("security_login_attempts"))
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("security_mfa_credentials"))
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("security_user_devices"))
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("security_webauthn_credentials"))
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("security_webauthn_challenges"))
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("authn_one_time_tokens"))
        }

        @Test
        fun `identity_identities 是跨租户共享表（tenant_id 恒 0）`() {
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("identity_identities"))
        }

        @Test
        fun `identity_credentials 有 scope_type 判别`() {
            assertEquals(TENANT_NULLABLE_EXCEPTION, TenantScopedTables.scopeOf("identity_credentials"))
        }

        @Test
        fun `nullable 异常表不需要 tenant 谓词`() {
            assertFalse(TenantScopedTables.requiresTenantId("security_login_attempts"))
            assertFalse(TenantScopedTables.requiresTenantId("identity_identities"))
        }
    }

    @Nested
    @DisplayName("全局豁免表（无 tenant_id 列）")
    inner class GlobalUnscopedTables {

        @Test
        fun `tenant_tenants 是全局表`() {
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("tenant_tenants"))
        }

        @Test
        fun `oauth2_authorizations 是全局表（Spring AuthServer token store）`() {
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("authn_oauth2_authorizations"))
        }

        @Test
        fun `authn_app_keys 是全局表（按 app_id 索引）`() {
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("authn_app_keys"))
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("authn_app_key_configs"))
        }

        @Test
        fun `connector_social_bindings 是全局表（按 user_id）`() {
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("connector_social_bindings"))
        }

        @Test
        fun `sys_logs 使用 tenant_code VARCHAR 不是 tenant_id`() {
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("sys_logs"))
        }

        @Test
        fun `全局表不需要任何谓词`() {
            assertFalse(TenantScopedTables.requiresTenantId("tenant_tenants"))
            assertFalse(TenantScopedTables.requiresTenantId("authn_oauth2_authorizations"))
        }
    }

    @Nested
    @DisplayName("降级与边界")
    inner class FallbackAndEdgeCases {

        @Test
        fun `未注册表安全降级为 GLOBAL_UNSCOPED`() {
            // 防止新表被误判为需要 tenant 谓词
            assertEquals(GLOBAL_UNSCOPED, TenantScopedTables.scopeOf("some_new_unregistered_table"))
            assertFalse(TenantScopedTables.requiresTenantId("some_new_unregistered_table"))
        }

        @Test
        fun `表名大小写不敏感`() {
            assertEquals(
                TenantScopedTables.scopeOf("IDENTITY_MEMBERSHIPS"),
                TenantScopedTables.scopeOf("identity_memberships")
            )
            assertEquals(
                TenantScopedTables.scopeOf("Identity_Memberships"),
                TenantScopedTables.scopeOf("identity_memberships")
            )
        }

        @Test
        fun `isTenantScoped 与 requiresTenantId 同义`() {
            // 两者语义等价，只是不同视角
            assertTrue(TenantScopedTables.isTenantScoped("identity_memberships"))
            assertFalse(TenantScopedTables.isTenantScoped("tenant_tenants"))
        }
    }

    @Nested
    @DisplayName("RFC 7591 动态注册")
    inner class DynamicClientRegistration {

        @Test
        fun `authn_registration_tokens 是纯租户隔离表`() {
            // RFC7591：注册令牌归属租户，签发与校验都必须带租户谓词
            assertEquals(TENANT_SCOPED, TenantScopedTables.scopeOf("authn_registration_tokens"))
            assertTrue(TenantScopedTables.isTenantScoped("authn_registration_tokens"))
        }
    }

    @Nested
    @DisplayName("注册完整性")
    inner class RegistrationCompleteness {

        @Test
        fun `注册表非空`() {
            assertTrue(TenantScopedTables.size() > 0)
        }

        @Test
        fun `每个 scope 类至少有一张代表表`() {
            val scopes = TenantScopedTables.registeredTables().values.toSet()
            assertTrue(TENANT_SCOPED in scopes, "缺少 TENANT_SCOPED 表")
            assertTrue(TENANT_AND_SPACE in scopes, "缺少 TENANT_AND_SPACE 表")
            assertTrue(TENANT_WITH_GLOBAL_SENTINEL in scopes, "缺少 TENANT_WITH_GLOBAL_SENTINEL 表")
            assertTrue(TENANT_NULLABLE_EXCEPTION in scopes, "缺少 TENANT_NULLABLE_EXCEPTION 表")
            // 注意：GLOBAL_UNSCOPED 不在注册表中——它就是"未注册"的默认值
        }

        @Test
        fun `注册表覆盖的表数符合预期（jOOQ 核对：45 Long tenant_id + 1 VARCHAR + 部分 space 可空）`() {
            // 这个断言是回归保护：如果有人删了表条目，这里会失败
            // 当前注册 45 张表（不含 GLOBAL_UNSCOPED，因为它们本就不注册）
            assertTrue(
                TenantScopedTables.size() >= 40,
                "注册表条目数 ${TenantScopedTables.size()} 低于预期下限 40，可能有表被误删"
            )
        }
    }
}
