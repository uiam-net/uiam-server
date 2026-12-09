package net.uiam.core.service.system

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class UuidBackfillTableRegistryContractTest {

    @Test
    fun `uuid backfill registry should include authn security related tables`() {
        val tables = UuidBackfillTableRegistry().tables.map { it.tableName }.toSet()

        listOf(
            "authn_token_exchange_logs",
            "security_login_attempts",
            "security_mfa_credentials",
            "security_user_devices",
            "authn_device_policies",
            "security_webauthn_credentials",
            "security_webauthn_challenges"
        ).forEach { tableName ->
            assertTrue(
                tables.contains(tableName),
                "UuidBackfillTableRegistry should include $tableName"
            )
        }
    }

    @Test
    fun `uuid backfill registry should include core legacy tables`() {
        // 从 CoreLegacyIdentifierContractTest 合并而来：验证核心/组织/字典表均在注册表中。
        // 原 @TableId 反射断言已随 jOOQ 重构废弃，按新方案重写。
        val tables = UuidBackfillTableRegistry().tables.map { it.tableName }.toSet()

        listOf(
            "tenant_configs",
            "tenant_domains",
            "tenant_settings",
            "org_membership_relations",
            "connector_configs",
            "connector_social_bindings"
        ).forEach { tableName ->
            assertTrue(
                tables.contains(tableName),
                "UuidBackfillTableRegistry should include $tableName"
            )
        }
    }

    @Test
    fun `uuid backfill registry should include authn flow domain tables`() {
        // 认证流程编排引擎（17-authn-flow 域）：6 表均带 uuid 列，必须登记回填
        val tables = UuidBackfillTableRegistry().tables.map { it.tableName }.toSet()

        listOf(
            "authn_flows",
            "authn_stages",
            "authn_flow_stage_bindings",
            "authn_policies",
            "authn_flow_policy_bindings",
            "authn_app_flow_bindings"
        ).forEach { tableName ->
            assertTrue(
                tables.contains(tableName),
                "UuidBackfillTableRegistry should include $tableName"
            )
        }
    }

    @Test
    fun `uuid backfill registry should include bridge domain tables`() {
        // legacy ERP sidecar bridge（03-identity 桥接域）：三张新表均带 uuid 列，必须登记回填
        val tables = UuidBackfillTableRegistry().tables.map { it.tableName }.toSet()

        listOf(
            "identity_source_bindings",
            "identity_source_sync_tasks",
            "identity_source_writeback_outbox"
        ).forEach { tableName ->
            assertTrue(
                tables.contains(tableName),
                "UuidBackfillTableRegistry should include $tableName"
            )
        }
    }
}
