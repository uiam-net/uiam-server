package net.uiam.core.service.system

data class UuidBackfillTable(val tableName: String)

class UuidBackfillTableRegistry(
    val tables: List<UuidBackfillTable> = DEFAULT_TABLES
) {

    companion object {
        private val DEFAULT_TABLES = listOf(
            // tenant 域
            UuidBackfillTable("tenant_tenants"),
            UuidBackfillTable("tenant_configs"),
            UuidBackfillTable("tenant_domains"),
            UuidBackfillTable("tenant_settings"),
            UuidBackfillTable("tenant_spaces"),
            // identity 域
            UuidBackfillTable("identity_memberships"),
            UuidBackfillTable("identity_credentials"),
            UuidBackfillTable("identity_group_members"),
            UuidBackfillTable("identity_groups"),
            UuidBackfillTable("identity_identities"),
            UuidBackfillTable("identity_account_transfers"),
            UuidBackfillTable("identity_identity_sources"),
            // 桥接域（legacy ERP sidecar bridge，2026-12-06）
            UuidBackfillTable("identity_source_bindings"),
            UuidBackfillTable("identity_source_sync_tasks"),
            UuidBackfillTable("identity_source_writeback_outbox"),
            UuidBackfillTable("identity_tags"),
            UuidBackfillTable("identity_user_filters"),
            UuidBackfillTable("space_invitations"),
            // org 域
            UuidBackfillTable("org_organizations"),
            UuidBackfillTable("org_membership_relations"),
            // authn 域
            UuidBackfillTable("authn_applications"),
            UuidBackfillTable("authn_app_space_bindings"),
            UuidBackfillTable("authn_oauth2_authorizations"),
            UuidBackfillTable("authn_app_keys"),
            UuidBackfillTable("authn_app_key_configs"),
            UuidBackfillTable("authn_token_exchange_logs"),
            UuidBackfillTable("authn_app_access_policies"),
            UuidBackfillTable("authn_app_group_members"),
            UuidBackfillTable("authn_one_time_tokens"),
            UuidBackfillTable("authn_registration_tokens"),
            UuidBackfillTable("application_app_groups"),
            // security 域
            UuidBackfillTable("security_login_attempts"),
            UuidBackfillTable("security_mfa_credentials"),
            UuidBackfillTable("security_user_devices"),
            UuidBackfillTable("authn_device_policies"),
            UuidBackfillTable("security_webauthn_credentials"),
            UuidBackfillTable("security_webauthn_challenges"),
            UuidBackfillTable("security_alerts"),
            UuidBackfillTable("security_password_histories"),
            // authz 域
            UuidBackfillTable("authz_menus"),
            UuidBackfillTable("authz_roles"),
            UuidBackfillTable("authz_permissions"),
            UuidBackfillTable("authz_role_permissions"),
            UuidBackfillTable("authz_role_data_permissions"),
            UuidBackfillTable("authz_subject_roles"),
            // API 使用埋点（api-usage-tracking S2）
            UuidBackfillTable("authz_api_usage"),
            UuidBackfillTable("authz_access_requests"),
            // 多模型权限系统 / RBAC2 SoD（2026-09-16）
            UuidBackfillTable("authz_abac_policies"),
            UuidBackfillTable("authz_acl_entries"),
            UuidBackfillTable("authz_role_conflicts"),
            // audit / system 域
            UuidBackfillTable("sys_logs"),
            UuidBackfillTable("sys_configs"),
            UuidBackfillTable("sys_ip_rules"),
            UuidBackfillTable("sys_sensitive_words"),
            // notify 域
            UuidBackfillTable("notify_announcements"),
            UuidBackfillTable("notify_templates"),
            UuidBackfillTable("notify_webhooks"),
            // connector 域
            UuidBackfillTable("connector_configs"),
            UuidBackfillTable("connector_social_bindings"),
            // metadata / agent 域（metadata_attribute_role_permissions 无 uuid 列，不注册）
            UuidBackfillTable("metadata_attributes"),
            UuidBackfillTable("metadata_attribute_options"),
            UuidBackfillTable("metadata_taxonomy_terms"),
            UuidBackfillTable("agent_tools"),
            UuidBackfillTable("agent_templates"),
            UuidBackfillTable("identity_agent_identities"),
            UuidBackfillTable("agent_outbound_providers"),
            UuidBackfillTable("agent_outbound_grants"),
            UuidBackfillTable("agent_tool_authorizations"),
            UuidBackfillTable("agent_action_approvals"),
            UuidBackfillTable("agent_tool_providers"),
            // job 域（任务中心：执行历史归档表镜像主表 uuid，一并登记）
            UuidBackfillTable("job_definitions"),
            UuidBackfillTable("job_trigger_requests"),
            UuidBackfillTable("job_instances"),
            UuidBackfillTable("job_execution_logs"),
            UuidBackfillTable("job_execution_logs_archive"),
            // 认证流程编排引擎 / 17-authn-flow 域（2026-09-19）
            UuidBackfillTable("authn_flows"),
            UuidBackfillTable("authn_stages"),
            UuidBackfillTable("authn_flow_stage_bindings"),
            UuidBackfillTable("authn_policies"),
            UuidBackfillTable("authn_flow_policy_bindings"),
            UuidBackfillTable("authn_app_flow_bindings"),
        )
        // 注意：authn_oauth2_authorization_consents 是 Spring Authorization Server 兼容表
        // （autoIncrement BIGINT、无 uuid 列），不能注册进回填清单，否则回填 SQL 会失败。
    }
}
