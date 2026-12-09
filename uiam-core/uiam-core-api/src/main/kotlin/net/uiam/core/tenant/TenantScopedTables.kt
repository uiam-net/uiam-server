package net.uiam.core.tenant

/**
 * 租户隔离表注册表
 *
 * 把 uiam-server 全部数据库表（按 jOOQ 生成代码 + Liquibase changelog 双重核对）
 * 分配到 [TableScope] 分类，作为 jOOQ VisitListener 校验、repository 扩展函数、
 * 以及 JWT-tenant 绑定逻辑的**单一事实源**。
 *
 * ## 为什么是硬编码 Map 而非元数据自动发现
 *
 * - `tenant_id` 列在表间并不统一：49 张为 `BIGINT`，8 张完全没有该列。
 * - 仅 2 张表有到 `tenant_tenants` 的 FK 约束，无法靠 FK 元数据推断作用域。
 * - 全局哨兵（`tenant_id = 0`）的语义无法从 schema 读出，是业务约定。
 * - 50+ 张表的清单是审计已确认的事实，硬编码最清晰、最易审查、最不易回归。
 *
 * ## 维护规则
 *
 * 新增表时**必须**在此注册，并在 [TenantScopedTablesTest] 中补一行断言。
 * 未注册的表会被 VisitListener 视为 `GLOBAL_UNSCOPED`（豁免），这是一个**潜在漏洞**——
 * 因此注册表故意做小而完备，配合测试覆盖。
 *
 * 表名一律使用数据库物理名（snake_case，jOOQ `Table.getName()` 返回值），
 * 不用 jOOQ 类名（PascalCase），以便 VisitListener 在 SQL AST 层直接比对。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
object TenantScopedTables {

    // ========== 表名常量（与 jOOQ Tables.java 的物理名对齐） ==========

    private const val TBL_AUTHZ_PERMISSIONS = "authz_permissions"
    private const val TBL_AUTHZ_MENUS = "authz_menus"
    private const val TBL_AUTHZ_ROLES = "authz_roles"
    private const val TBL_AUTHZ_ROLE_PERMISSIONS = "authz_role_permissions"
    private const val TBL_AUTHZ_ROLE_DATA_PERMISSIONS = "authz_role_data_permissions"
    private const val TBL_AUTHZ_SUBJECT_ROLES = "authz_subject_roles"
    private const val TBL_AUTHZ_API_USAGE = "authz_api_usage"
    private const val TBL_AUTHZ_ACCESS_REQUESTS = "authz_access_requests"
    private const val TBL_AUTHZ_ABAC_POLICIES = "authz_abac_policies"
    private const val TBL_AUTHZ_ACL_ENTRIES = "authz_acl_entries"
    private const val TBL_AUTHZ_ROLE_CONFLICTS = "authz_role_conflicts"
    private const val TBL_AUTHN_APPLICATIONS = "authn_applications"
    private const val TBL_AUTHN_APP_SPACE_BINDINGS = "authn_app_space_bindings"
    private const val TBL_AUTHN_APP_GROUPS = "application_app_groups"
    private const val TBL_AUTHN_APP_GROUP_MEMBERS = "authn_app_group_members"
    private const val TBL_IDENTITY_AGENT_IDENTITIES = "identity_agent_identities"
    private const val TBL_AGENT_TOOLS = "agent_tools"
    private const val TBL_AGENT_TEMPLATES = "agent_templates"
    private const val TBL_AGENT_OUTBOUND_PROVIDERS = "agent_outbound_providers"
    private const val TBL_AGENT_OUTBOUND_GRANTS = "agent_outbound_grants"
    private const val TBL_AGENT_ACTION_APPROVALS = "agent_action_approvals"
    private const val TBL_AGENT_TOOL_AUTHORIZATIONS = "agent_tool_authorizations"
    private const val TBL_AGENT_TOOL_PROVIDERS = "agent_tool_providers"
    private const val TBL_AUTHN_APP_ACCESS_POLICIES = "authn_app_access_policies"
    private const val TBL_AUTHN_DEVICE_POLICIES = "authn_device_policies"
    private const val TBL_IDENTITY_MEMBERSHIPS = "identity_memberships"
    private const val TBL_IDENTITY_GROUPS = "identity_groups"
    private const val TBL_IDENTITY_GROUP_MEMBERS = "identity_group_members"
    // 标签数据已于扩展属性迁移后退役（TagToAttributeMigrationRunner 迁移至 LABEL 字段），
    // 两表保留一版供回滚核对，drop 待下一版本；注册保留（表仍在）
    private const val TBL_IDENTITY_TAGS = "identity_tags"
    private const val TBL_IDENTITY_TAG_RELATIONS = "identity_tag_relations"
    private const val TBL_IDENTITY_IDENTITY_SOURCES = "identity_identity_sources"
    // legacy ERP sidecar bridge（03-identity 桥接域，2026-12-06）：绑定/同步任务/回写发件箱
    private const val TBL_IDENTITY_SOURCE_BINDINGS = "identity_source_bindings"
    private const val TBL_IDENTITY_SOURCE_SYNC_TASKS = "identity_source_sync_tasks"
    private const val TBL_IDENTITY_SOURCE_WRITEBACK_OUTBOX = "identity_source_writeback_outbox"
    private const val TBL_IDENTITY_IDENTITIES = "identity_identities"
    private const val TBL_IDENTITY_CREDENTIALS = "identity_credentials"
    private const val TBL_METADATA_ATTRIBUTES = "metadata_attributes"
    private const val TBL_METADATA_ATTRIBUTE_OPTIONS = "metadata_attribute_options"
    private const val TBL_METADATA_ATTRIBUTE_ROLE_PERMISSIONS = "metadata_attribute_role_permissions"
    private const val TBL_METADATA_TAXONOMY_TERMS = "metadata_taxonomy_terms"
    private const val TBL_IDENTITY_USER_FILTERS = "identity_user_filters"
    private const val TBL_SPACE_INVITATIONS = "space_invitations"
    private const val TBL_TENANT_SPACES = "tenant_spaces"
    private const val TBL_TENANT_CONFIGS = "tenant_configs"
    private const val TBL_TENANT_DOMAINS = "tenant_domains"
    private const val TBL_TENANT_SETTINGS = "tenant_settings"
    private const val TBL_ORG_ORGANIZATIONS = "org_organizations"
    private const val TBL_ORG_MEMBERSHIP_RELATIONS = "org_membership_relations"
    private const val TBL_SYS_CONFIGS = "sys_configs"
    private const val TBL_SYS_SENSITIVE_WORDS = "sys_sensitive_words"
    private const val TBL_SYS_IP_RULES = "sys_ip_rules"
    private const val TBL_NOTIFY_ANNOUNCEMENTS = "notify_announcements"
    private const val TBL_NOTIFY_ANNOUNCEMENT_READS = "notify_announcement_reads"
    private const val TBL_NOTIFY_TEMPLATES = "notify_templates"
    private const val TBL_NOTIFY_WEBHOOKS = "notify_webhooks"
    private const val TBL_NOTIFY_WEBHOOK_DELIVERIES = "notify_webhook_deliveries"
    private const val TBL_SECURITY_ALERTS = "security_alerts"
    private const val TBL_SECURITY_RISK_PROFILES = "security_risk_profiles"
    private const val TBL_SECURITY_RISK_LABELS = "security_risk_labels"
    private const val TBL_SECURITY_DEPARTURE_SIGNALS = "security_departure_signals"
    private const val TBL_SECURITY_PASSWORD_HISTORIES = "security_password_histories"
    private const val TBL_SECURITY_LOGIN_ATTEMPTS = "security_login_attempts"
    private const val TBL_SECURITY_MFA_CREDENTIALS = "security_mfa_credentials"
    private const val TBL_SECURITY_USER_DEVICES = "security_user_devices"
    private const val TBL_SECURITY_WEBAUTHN_CREDENTIALS = "security_webauthn_credentials"
    private const val TBL_SECURITY_WEBAUTHN_CHALLENGES = "security_webauthn_challenges"
    private const val TBL_AUTHN_ONE_TIME_TOKENS = "authn_one_time_tokens"
    private const val TBL_AUTHN_TOKEN_EXCHANGE_LOGS = "authn_token_exchange_logs"
    private const val TBL_AUTHN_REGISTRATION_TOKENS = "authn_registration_tokens"
    private const val TBL_CONNECTOR_CONFIGS = "connector_configs"
    // 认证流程编排引擎（17-authn-flow 域，2026-09-19）
    private const val TBL_AUTHN_FLOWS = "authn_flows"
    private const val TBL_AUTHN_STAGES = "authn_stages"
    private const val TBL_AUTHN_FLOW_STAGE_BINDINGS = "authn_flow_stage_bindings"
    private const val TBL_AUTHN_POLICIES = "authn_policies"
    private const val TBL_AUTHN_FLOW_POLICY_BINDINGS = "authn_flow_policy_bindings"
    private const val TBL_AUTHN_APP_FLOW_BINDINGS = "authn_app_flow_bindings"

    // ========== 注册表主体（表名 -> 作用域） ==========
    //
    // 分类依据：Liquibase changelog（migrations/ 与 data/）+ jOOQ Tables.java 字段类型。
    // 关键判据：
    //   - tenant_id BIGINT NOT NULL，且 seed 数据用 tenant_id=0 → TENANT_WITH_GLOBAL_SENTINEL
    //   - tenant_id BIGINT NOT NULL，space_id BIGINT NOT NULL (default 0) → TENANT_AND_SPACE
    //   - tenant_id BIGINT NOT NULL，无 space_id → TENANT_SCOPED
    //   - tenant_id nullable / VARCHAR / 恒为 0 → TENANT_NULLABLE_EXCEPTION
    //   - 无 tenant_id 列 → GLOBAL_UNSCOPED

    private val REGISTRY: Map<String, TableScope> = mapOf(
        // ---- 带全局哨兵 (tenant_id = 0 为系统元数据) ----
        // 权限/菜单/字典/模板等系统级目录：所有租户共享 tenant_id=0 行
        TBL_AUTHZ_PERMISSIONS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_AUTHZ_MENUS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        // RBAC2 职责分离（SoD）：tenant_id=0 行是系统级全局互斥约束（对所有租户生效）
        TBL_AUTHZ_ROLE_CONFLICTS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_NOTIFY_TEMPLATES to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_SYS_CONFIGS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_SYS_SENSITIVE_WORDS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_SYS_IP_RULES to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_NOTIFY_ANNOUNCEMENTS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,
        TBL_SECURITY_ALERTS to TableScope.TENANT_WITH_GLOBAL_SENTINEL,

        // ---- 租户 + 空间双维度 (tenant_id NOT NULL, space_id NOT NULL default 0) ----
        TBL_IDENTITY_MEMBERSHIPS to TableScope.TENANT_AND_SPACE,
        TBL_METADATA_ATTRIBUTES to TableScope.TENANT_AND_SPACE,
        TBL_METADATA_ATTRIBUTE_OPTIONS to TableScope.TENANT_AND_SPACE,
        TBL_METADATA_ATTRIBUTE_ROLE_PERMISSIONS to TableScope.TENANT_AND_SPACE,
        TBL_METADATA_TAXONOMY_TERMS to TableScope.TENANT_AND_SPACE,
        TBL_IDENTITY_USER_FILTERS to TableScope.TENANT_AND_SPACE,
        TBL_TENANT_SPACES to TableScope.TENANT_AND_SPACE,
        TBL_IDENTITY_GROUPS to TableScope.TENANT_AND_SPACE,
        TBL_IDENTITY_TAGS to TableScope.TENANT_AND_SPACE,
        TBL_SPACE_INVITATIONS to TableScope.TENANT_AND_SPACE,
        TBL_ORG_MEMBERSHIP_RELATIONS to TableScope.TENANT_AND_SPACE,
        TBL_AUTHN_APP_SPACE_BINDINGS to TableScope.TENANT_AND_SPACE,
        TBL_NOTIFY_ANNOUNCEMENT_READS to TableScope.TENANT_AND_SPACE,
        TBL_NOTIFY_WEBHOOKS to TableScope.TENANT_AND_SPACE,
        TBL_CONNECTOR_CONFIGS to TableScope.TENANT_AND_SPACE,
        // 以下表的 space_id 可空 (NULL = 租户全局)，但仍需 tenant 谓词，归入双维度
        TBL_AUTHZ_SUBJECT_ROLES to TableScope.TENANT_AND_SPACE,
        TBL_AUTHN_APP_ACCESS_POLICIES to TableScope.TENANT_AND_SPACE,
        TBL_AUTHZ_ROLES to TableScope.TENANT_AND_SPACE, // 内置角色模板用 tenant_id=0，但亦可能 tenant-specific
        TBL_AUTHZ_ROLE_DATA_PERMISSIONS to TableScope.TENANT_AND_SPACE,
        TBL_NOTIFY_WEBHOOK_DELIVERIES to TableScope.TENANT_AND_SPACE,
        // 成员风险画像/标签/离职信号（employee-risk-profiling）：跟随成员归属租户+空间
        TBL_SECURITY_RISK_PROFILES to TableScope.TENANT_AND_SPACE,
        TBL_SECURITY_RISK_LABELS to TableScope.TENANT_AND_SPACE,
        TBL_SECURITY_DEPARTURE_SIGNALS to TableScope.TENANT_AND_SPACE,

        // ---- 纯租户隔离 (tenant_id NOT NULL, 无 space_id) ----
        TBL_TENANT_CONFIGS to TableScope.TENANT_SCOPED,
        TBL_TENANT_DOMAINS to TableScope.TENANT_SCOPED,
        TBL_TENANT_SETTINGS to TableScope.TENANT_SCOPED,
        TBL_ORG_ORGANIZATIONS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_APPLICATIONS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_APP_GROUPS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_APP_GROUP_MEMBERS to TableScope.TENANT_SCOPED,
        // 智能体身份码（AIC）登记：tenant_id NOT NULL，无 space_id；
        // aic 列的全局唯一约束是跨租户正确性约束，不弱化租户可见性边界
        TBL_IDENTITY_AGENT_IDENTITIES to TableScope.TENANT_SCOPED,
        // Agent 主体模型（P6）：AI 服务定义与登记行均为租户资源；
        // agent_tools 自 P4 起即含 tenant_id（0=系统内置），此前漏注册，此处一并补齐
        TBL_AGENT_TEMPLATES to TableScope.TENANT_SCOPED,
        TBL_AGENT_TOOLS to TableScope.TENANT_SCOPED,
        TBL_AGENT_OUTBOUND_PROVIDERS to TableScope.TENANT_SCOPED,
        TBL_AGENT_OUTBOUND_GRANTS to TableScope.TENANT_SCOPED,
        TBL_AGENT_TOOL_AUTHORIZATIONS to TableScope.TENANT_SCOPED,
        TBL_AGENT_ACTION_APPROVALS to TableScope.TENANT_SCOPED,
        // 统一工具集成控制面（UTIS v1）：工具提供方登记行为租户资源
        TBL_AGENT_TOOL_PROVIDERS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_DEVICE_POLICIES to TableScope.TENANT_SCOPED,
        TBL_AUTHZ_ROLE_PERMISSIONS to TableScope.TENANT_SCOPED,
        TBL_IDENTITY_GROUP_MEMBERS to TableScope.TENANT_SCOPED,
        TBL_IDENTITY_TAG_RELATIONS to TableScope.TENANT_SCOPED,
        TBL_IDENTITY_IDENTITY_SOURCES to TableScope.TENANT_SCOPED,
        // 身份源桥接域（legacy ERP sidecar bridge）：tenant_id NOT NULL，绑定表另有 space_id NOT NULL，
        // 均为租户资源；同步任务与回写发件箱跟随身份源归属租户
        TBL_IDENTITY_SOURCE_BINDINGS to TableScope.TENANT_SCOPED,
        TBL_IDENTITY_SOURCE_SYNC_TASKS to TableScope.TENANT_SCOPED,
        TBL_IDENTITY_SOURCE_WRITEBACK_OUTBOX to TableScope.TENANT_SCOPED,
        TBL_SECURITY_PASSWORD_HISTORIES to TableScope.TENANT_SCOPED,
        // Token Exchange 审计日志：tenant_id BIGINT NOT NULL；纯写入（无 SELECT 路径），
        // 0 = 系统哨兵值（subject_token 无租户时）
        TBL_AUTHN_TOKEN_EXCHANGE_LOGS to TableScope.TENANT_SCOPED,
        // RFC7591 动态客户端注册令牌：tenant_id BIGINT NOT NULL，签发/校验/吊销全走租户谓词
        TBL_AUTHN_REGISTRATION_TOKENS to TableScope.TENANT_SCOPED,
        // API 使用埋点（api-usage-tracking S2）：tenant_id NOT NULL 无 space_id；
        // 事实表纯写入，member/endpoint 维度均在租户内
        TBL_AUTHZ_API_USAGE to TableScope.TENANT_SCOPED,
        // 访问申请治理留痕（access-request S7）：tenant_id NOT NULL，无 space 列
        TBL_AUTHZ_ACCESS_REQUESTS to TableScope.TENANT_SCOPED,
        // 多模型权限系统（2026-09-16）：ABAC 策略 / ACL 条目，tenant_id NOT NULL、
        // space_id 可空（NULL = 租户全局），与 authz_subject_roles 同类归入双维度。
        // 首版漏注册导致 findByUuid/page 的 andTenantIdIfScoped 退化为 no-op（管理面
        // 分页跨租户泄漏），此处补齐
        TBL_AUTHZ_ABAC_POLICIES to TableScope.TENANT_AND_SPACE,
        TBL_AUTHZ_ACL_ENTRIES to TableScope.TENANT_AND_SPACE,

        // 认证流程编排引擎（17-authn-flow 域，2026-09-19）：
        // authn_policies 的 space_id 可空（NULL = 租户全局），与 authz_abac_policies 同类归入双维度
        TBL_AUTHN_POLICIES to TableScope.TENANT_AND_SPACE,
        // 流程/阶段/三类绑定表：tenant_id NOT NULL、无 space_id，均为租户资源
        TBL_AUTHN_FLOWS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_STAGES to TableScope.TENANT_SCOPED,
        TBL_AUTHN_FLOW_STAGE_BINDINGS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_FLOW_POLICY_BINDINGS to TableScope.TENANT_SCOPED,
        TBL_AUTHN_APP_FLOW_BINDINGS to TableScope.TENANT_SCOPED,

        // ---- 特殊：tenant_id 可空 / 类型异常 / 跨租户 ----
        // 认证前写入（租户尚未解析）
        TBL_SECURITY_LOGIN_ATTEMPTS to TableScope.TENANT_NULLABLE_EXCEPTION,
        TBL_SECURITY_MFA_CREDENTIALS to TableScope.TENANT_NULLABLE_EXCEPTION,
        TBL_SECURITY_USER_DEVICES to TableScope.TENANT_NULLABLE_EXCEPTION,
        TBL_SECURITY_WEBAUTHN_CREDENTIALS to TableScope.TENANT_NULLABLE_EXCEPTION,
        TBL_SECURITY_WEBAUTHN_CHALLENGES to TableScope.TENANT_NULLABLE_EXCEPTION,
        TBL_AUTHN_ONE_TIME_TOKENS to TableScope.TENANT_NULLABLE_EXCEPTION,
        // 跨租户共享：identity_identities.tenant_id 恒为 0（全局人员表）
        TBL_IDENTITY_IDENTITIES to TableScope.TENANT_NULLABLE_EXCEPTION,
        // identity_credentials 有 scope_type 判别 (GLOBAL/TENANT/EXTERNAL)
        TBL_IDENTITY_CREDENTIALS to TableScope.TENANT_NULLABLE_EXCEPTION
    )

    // ========== 公共 API ==========

    /**
     * 查询表的作用域分类。
     *
     * @param tableName 数据库物理名（snake_case），大小写不敏感
     * @return 作用域；未注册表返回 [TableScope.GLOBAL_UNSCOPED]（保守地豁免，
     *         避免新表误伤，但依赖测试覆盖保证注册完整性）
     */
    fun scopeOf(tableName: String): TableScope =
        REGISTRY[tableName.lowercase()] ?: TableScope.GLOBAL_UNSCOPED

    /**
     * 该表是否属于租户隔离范畴（即 VisitListener 会校验它）。
     */
    fun isTenantScoped(tableName: String): Boolean =
        scopeOf(tableName).requiresTenantIdPredicate()

    /**
     * 该表是否需要 `tenant_id = ?` 谓词（前三类的并集）。
     */
    fun requiresTenantId(tableName: String): Boolean =
        scopeOf(tableName).requiresTenantIdPredicate()

    /**
     * 该表的查询谓词是否应包含 `OR tenant_id = 0`（全局哨兵）。
     */
    fun hasGlobalSentinel(tableName: String): Boolean =
        scopeOf(tableName).hasGlobalSentinel()

    /**
     * 返回所有已注册表名（主要用于测试和诊断）。
     */
    fun registeredTables(): Map<String, TableScope> = REGISTRY.toMap()

    /**
     * 已注册表总数（测试用）。
     */
    fun size(): Int = REGISTRY.size
}
