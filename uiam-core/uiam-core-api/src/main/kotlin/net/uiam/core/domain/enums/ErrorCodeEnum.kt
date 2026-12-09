package net.uiam.core.domain.enums

/**
 * 错误码枚举
 *
 * 错误码规则（2026-10-03 对齐基线标准 R2 §八.4）：
 * - 5 位 = HTTP 状态三位 + 业务子码两位（如 40101 = 401 + 01）；
 * - 子码在同一 HTTP 状态内按声明序自增；语义分段用注释分节表达；
 * - 旧类别制码（1xxxx/2xxxx/…）在 LEGACY_CODES 保留兼容窗口。
 *
 * @author UIAM Team
 */
enum class ErrorCodeEnum(
    val code: Int,
    val message: String,
    val httpStatus: Int = 400
) {
    // ========== 成功 ==========
    SUCCESS(0, "Success", 200),

    // ========== 认证错误 1xxxx ==========
    AUTHENTICATION_FAILED(40101, "Authentication failed", 401),
    INVALID_CREDENTIALS(40001, "Invalid username or password", 400),
    ACCOUNT_DISABLED(40102, "Account is disabled", 401),
    ACCOUNT_LOCKED(40103, "Account is locked", 401),
    ACCOUNT_EXPIRED(40104, "Account has expired", 401),
    CREDENTIALS_EXPIRED(40105, "Credentials have expired", 401),
    TOKEN_INVALID(40106, "Invalid token", 401),
    TOKEN_EXPIRED(40107, "Token has expired", 401),
    TOKEN_REVOKED(40108, "Token has been revoked", 401),
    REFRESH_TOKEN_INVALID(40109, "Invalid refresh token", 401),
    MFA_REQUIRED(40110, "Multi-factor authentication required", 401),
    MFA_CODE_INVALID(40111, "Invalid MFA code", 401),
    CAPTCHA_REQUIRED(40112, "Captcha required", 401),
    CAPTCHA_INVALID(40113, "Invalid captcha", 401),
    VERIFICATION_CODE_INVALID(40002, "Invalid verification code", 400),
    VERIFICATION_CODE_EXPIRED(40003, "Verification code has expired", 400),
    NOT_IMPLEMENTED(50101, "Feature not implemented", 501),

    // ========== Authn Flow ==========
    // 编码注记（2026-09-19）：brief 原定 10030–10034，与 CAPTCHA 撞号顺延至 1007x；
    // 2026-11-18 合入 main 后按分段守卫（http×100+两位子码）重编号，各落对应状态段尾。
    FLOW_NOT_FOUND(40436, "Authentication flow not found", 404),
    FLOW_SESSION_EXPIRED(40123, "Authentication flow session expired", 401),
    FLOW_DENIED_BY_POLICY(40124, "Authentication denied by policy", 401),
    FLOW_STAGE_INVALID(40926, "Stage submission does not match current step", 409),
    FLOW_RETRY_LIMIT(42903, "Stage retry limit exceeded", 429),

    // ========== 授权错误 2xxxx ==========
    ACCESS_DENIED(40301, "Access denied", 403),
    INSUFFICIENT_PERMISSIONS(40302, "Insufficient permissions", 403),
    ROLE_NOT_FOUND(40401, "Role not found", 404),
    PERMISSION_NOT_FOUND(40402, "Permission not found", 404),
    PERMISSION_ALREADY_EXISTS(40901, "Permission already exists", 409),
    PERMISSION_UPDATE_DENIED(40303, "System permission cannot be modified", 403),
    PERMISSION_DELETE_DENIED(40304, "System permission cannot be deleted", 403),
    PERMISSION_HAS_CHILDREN(40004, "Permission has children, cannot delete", 400),
    SCOPE_INSUFFICIENT(40305, "Insufficient scope", 403),
    ABAC_POLICY_NOT_FOUND(40403, "ABAC policy not found", 404),
    ABAC_POLICY_CONDITION_INVALID(40005, "ABAC policy condition invalid", 400),
    ABAC_POLICY_NAME_DUPLICATED(40902, "ABAC policy name duplicated in scope", 409),
    ACL_ENTRY_NOT_FOUND(40404, "ACL entry not found", 404),
    AUTHZ_MODEL_UNSUPPORTED(40006, "Authorization model unsupported", 400),
    ROLE_CONFLICT_NOT_FOUND(40405, "Role conflict constraint not found", 404),
    ROLE_CONFLICT_DUPLICATED(40903, "Role conflict pair already defined in tenant", 409),
    ROLE_CONFLICT_ROLES_INVALID(40007, "Role conflict roles invalid", 400),
    ROLE_CONFLICT_SSD_VIOLATION(40904, "Assignment violates SSD separation of duties", 409),
    ROLE_PARENT_INVALID(40008, "Role parent invalid", 400),
    ROLE_PARENT_CYCLE(40009, "Role parent would create a hierarchy cycle", 400),
    ROLE_HAS_CHILDREN(40010, "Role has child roles, cannot delete", 400),
    ROLE_CARDINALITY_EXCEEDED(40905, "Role member cardinality limit exceeded", 409),

    // ========== 资源错误 3xxxx ==========
    RESOURCE_NOT_FOUND(40406, "Resource not found", 404),
    USER_NOT_FOUND(40407, "User not found", 404),
    CLIENT_NOT_FOUND(40408, "Client not found", 404),
    TENANT_NOT_FOUND(40409, "Tenant not found", 404),
    ORGANIZATION_NOT_FOUND(40410, "Organization not found", 404),
    SPACE_NOT_FOUND(40411, "Space not found", 404),
    TENANT_DISABLED(40306, "Tenant is disabled", 403),
    IDENTITY_NOT_FOUND(40412, "Identity not found", 404),
    MEMBERSHIP_NOT_FOUND(40413, "Membership not found", 404),
    RESOURCE_ALREADY_EXISTS(40906, "Resource already exists", 409),
    USER_ALREADY_EXISTS(40907, "User already exists", 409),
    IDENTITY_ALREADY_EXISTS(40908, "Identity already exists", 409),
    MEMBERSHIP_ALREADY_EXISTS(40909, "Membership already exists", 409),
    CREDENTIAL_INVALID(40114, "Invalid credential", 401),
    CREDENTIAL_NOT_FOUND(40414, "Credential not found", 404),
    LOGIN_FAILED(40011, "Login failed", 400),
    // HR 签发一次性密码（2026-12-07）：临时口令正确但必须先改密——所有登录入口统一
    // 403 problem（code = password_change_required），不发任何令牌、不计登录失败
    PASSWORD_CHANGE_REQUIRED(40320, "Password change required before this account can sign in", 403),

    // Personal API Key 相关
    API_KEY_NOT_FOUND(40415, "API Key 不存在", 404),
    API_KEY_EXPIRED(40115, "API Key 已过期", 401),
    API_KEY_REVOKED(40116, "API Key 已被撤销", 401),
    API_KEY_LIMIT_EXCEEDED(40012, "API Key 数量已达上限", 400),

    // Connector 相关
    // 迁移注记（2026-09-05）：原 30020 与 LOGIN_FAILED 撞号，迁 3xxxx 段空闲值；
    // 迁移前 fromCode(30020) 会把本错误误解析为 LOGIN_FAILED。全仓引用均为枚举名
    // （grep 已核实，无硬编码 30020 消费点），调用方零改动。
    CONNECTOR_NOT_FOUND(40416, "Connector not found or not enabled", 404),
    CONNECTOR_NOT_ENABLED(40013, "Connector is not enabled", 400),
    CONNECTOR_CONFIG_INVALID(40014, "Invalid connector configuration", 400),
    CONNECTOR_AUTH_FAILED(40117, "Social authentication failed", 401),
    SOCIAL_IDENTITY_NOT_FOUND(40417, "Social identity not found", 404),
    SOCIAL_IDENTITY_ALREADY_BOUND(40910, "Social identity already bound to another user", 409),
    SOCIAL_IDENTITY_BIND_FAILED(40015, "Failed to bind social identity", 400),

    // Agent 相关（30030–30039；配额超限复用既有 QUOTA_EXCEEDED(40022)，裁决 R2）
    AGENT_NOT_FOUND(40418, "Agent not found", 404),
    AGENT_TEMPLATE_NOT_FOUND(40419, "Agent template not found", 404),
    AGENT_TEMPLATE_IN_USE(40911, "Agent template is referenced by agents", 409),
    AGENT_LIFECYCLE_INVALID(40912, "Invalid agent lifecycle transition", 409),
    AGENT_AIC_STATUS_INVALID(40307, "Agent AIC status does not permit this operation", 403),
    AGENT_OWNER_REQUIRED(40016, "Agent owner team and user are required", 400),
    AGENT_DELEGATION_NOT_ALLOWED(40308, "Agent does not allow delegation", 403),
    AGENT_DELEGATION_DEPTH_EXCEEDED(40309, "Agent delegation depth exceeded", 403),
    AGENT_EXTERNAL_MAPPING_CONFLICT(40913, "External agent mapping already bound to another agent", 409),
    AGENT_CODE_DUPLICATED(40914, "Agent code already exists in tenant", 409),
    AGENT_OUTBOUND_STATE_INVALID(40046, "Invalid or expired outbound OAuth state", 400),
    AGENT_OUTBOUND_REDIRECT_URI_INVALID(40047, "Outbound OAuth redirect_uri is not in allowlist", 400),
    AGENT_OUTBOUND_PROVIDER_NOT_FOUND(40437, "Outbound OAuth provider not found", 404),
    AGENT_OUTBOUND_GRANT_NOT_FOUND(40438, "Outbound OAuth grant not found", 404),
    AGENT_OUTBOUND_PROVIDER_CODE_DUPLICATED(40927, "Outbound OAuth provider code already exists", 409),
    AGENT_OUTBOUND_TOKEN_EXCHANGE_FAILED(50203, "Outbound OAuth token exchange failed", 502),
    AGENT_APPROVAL_SELF_FORBIDDEN(40317, "违反职责分离原则，禁止审批本人发起的操作", 403),
    AGENT_MANDATE_INVALID(40318, "Execution Mandate 无效、已过期或参数不匹配", 403),
    AGENT_APPROVAL_NOT_FOUND(40439, "动作审批单不存在", 404),
    AGENT_APPROVAL_STATE_INVALID(40928, "动作审批单状态不允许此操作", 409),

    // UTIS v1（统一工具集成控制面，2026-12-08）：工具提供方管理面（/admv1/tool-providers）
    // 与运行面（/v1/tool-providers/**，Task 6）——FORBIDDEN 统一拒绝出口不区分具体
    // 失败点（照 BRIDGE_SOURCE_FORBIDDEN 语义），避免向 PEP 凭证持有方泄露匹配细节
    TOOL_PROVIDER_NOT_FOUND(40442, "Tool provider not found", 404),
    TOOL_PROVIDER_CODE_CONFLICT(40933, "Tool provider code already exists in tenant", 409),
    TOOL_PROVIDER_FORBIDDEN(40321, "Tool provider operation not permitted", 403),

    // ========== legacy ERP sidecar bridge（桥接域，2026-12-06） ==========
    // 身份源桥接（erp_master/hybrid/uiam_master 主权、透传认证、回写发件箱）业务失败。
    BRIDGE_SOURCE_FORBIDDEN(40319, "该身份源不允许此操作", 403),
    IDENTITY_SOURCE_NOT_FOUND(40440, "身份源不存在", 404),
    EXTERNAL_MAPPING_NOT_FOUND(40441, "外部实体映射不存在", 404),
    SOURCE_MANAGED_READONLY(40929, "该对象由身份源托管，当前阶段只读", 409),
    SOVEREIGNTY_ALREADY_UIAM_MASTER(40930, "该身份源主权已在 UIAM", 409),
    SOVEREIGNTY_TRANSITION_INVALID(40931, "该身份源主权模式不允许此切换", 409),
    SOVEREIGNTY_CLAIM_NOT_ALLOWED(40932, "当前状态不允许接管主权", 409),
    IDENTITY_SOURCE_UNREACHABLE(50302, "身份源不可达", 503),

    // 迁移注记（2026-09-05）：原 30010/30011 与 RESOURCE_ALREADY_EXISTS/USER_ALREADY_EXISTS
    // 撞号，迁 1xxxx 认证段空闲值；两常量当前全仓零调用点（grep 已核实）。
    NO_TENANT_MEMBERSHIP(40017, "User has not joined any tenant", 400),
    MULTIPLE_TENANTS(40018, "User belongs to multiple tenants, please select a tenant first", 400),

    // ========== 业务错误 4xxxx ==========
    BUSINESS_ERROR(40019, "Business error", 400),
    VALIDATION_ERROR(40020, "Validation error", 400),
    INVALID_PARAMETER(40021, "Invalid parameter", 400),
    OPERATION_NOT_ALLOWED(40022, "Operation not allowed", 400),
    PASSWORD_POLICY_VIOLATION(40023, "Password does not meet policy requirements", 400),
    PASSWORD_SAME_AS_OLD(40024, "New password cannot be the same as old password", 400),
    PASSWORD_MISMATCH(40025, "Passwords do not match", 400),
    LOGIN_LIMIT_EXCEEDED(42901, "Login attempts exceeded", 429),
    RATE_LIMIT_EXCEEDED(42902, "Rate limit exceeded", 429),
    QUOTA_EXCEEDED(40310, "Quota limit exceeded", 403),
    FEATURE_DISABLED(40311, "该功能在当前空间未启用", 403),
    INVITATION_NOT_FOUND(40420, "邀请不存在", 404),
    INVITATION_EXPIRED(40026, "邀请已过期", 400),
    INVITATION_MAX_USES_EXCEEDED(40027, "邀请次数已用完", 400),
    INVITATION_EMAIL_MISMATCH(40028, "邀请邮箱不匹配", 400),

    // ========== 通知/公告/Webhook/模板（410xx） ==========
    ANNOUNCEMENT_NOT_FOUND(40421, "公告不存在", 404),
    ANNOUNCEMENT_ALREADY_PUBLISHED(40029, "公告已发布，不可修改", 400),
    NOTIFY_TEMPLATE_NOT_FOUND(40422, "通知模板不存在", 404),
    NOTIFY_TEMPLATE_CODE_DUPLICATED(40915, "通知模板编码已存在", 409),
    NOTIFY_TEMPLATE_RENDER_FAILED(40030, "通知模板渲染失败", 400),
    WEBHOOK_NOT_FOUND(40423, "Webhook 不存在", 404),
    WEBHOOK_DELIVERY_NOT_FOUND(40424, "Webhook 投递记录不存在", 404),

    // ========== 用户标签（411xx） ==========
    TAG_NOT_FOUND(40425, "标签不存在", 404),
    TAG_NAME_DUPLICATED(40916, "标签名称已存在", 409),
    TAG_ALREADY_BOUND(40917, "标签已绑定到该对象", 409),

    // ========== 一次性令牌 / Magic Link（412xx） ==========
    ONE_TIME_TOKEN_INVALID(40118, "令牌无效或不存在", 401),
    ONE_TIME_TOKEN_EXPIRED(40119, "令牌已过期", 401),
    ONE_TIME_TOKEN_CONSUMED(40120, "令牌已被使用", 401),
    ONE_TIME_TOKEN_REVOKED(40121, "令牌已被撤销", 401),

    // ========== 系统配置 / 敏感词 / IP规则 / 安全告警（413xx） ==========
    SYSTEM_CONFIG_NOT_FOUND(40426, "系统配置不存在", 404),
    SYSTEM_CONFIG_KEY_DUPLICATED(40918, "配置键已存在", 409),
    SYSTEM_CONFIG_SYSTEM_IMMUTABLE(40031, "系统内置配置不可删除", 400),
    SENSITIVE_WORD_NOT_FOUND(40427, "敏感词不存在", 404),
    SENSITIVE_WORD_DUPLICATED(40919, "敏感词已存在", 409),
    SENSITIVE_HIT(40032, "内容包含敏感词", 400),
    IP_RULE_NOT_FOUND(40428, "IP 规则不存在", 404),
    IP_RULE_DUPLICATED(40920, "IP 规则已存在", 409),
    IP_BLOCKED(40312, "当前 IP 被禁止访问", 403),
    SECURITY_ALERT_NOT_FOUND(40429, "安全告警不存在", 404),
    PASSWORD_HISTORY_VIOLATION(40033, "新密码与历史密码重复", 400),

    // ========== 扩展属性 + 字典词条（414xx，原扩展属性段，更名保号） ==========
    ATTRIBUTE_NOT_FOUND(40430, "扩展属性不存在", 404),
    ATTRIBUTE_KEY_DUPLICATED(40921, "属性键已存在", 409),
    ATTRIBUTE_VALUE_INVALID(40034, "扩展属性值不合法", 400),
    ATTRIBUTE_NOT_FILTERABLE(40035, "扩展属性不可用于当前搜索", 400),
    ATTRIBUTE_OPTION_NOT_FOUND(40431, "属性选项不存在", 404),
    ATTRIBUTE_PERMISSION_DENIED(40313, "无权访问该属性", 403),
    ATTRIBUTE_NOT_EDITABLE(40314, "属性不可编辑", 403),
    USER_FILTER_NOT_FOUND(40432, "保存的筛选不存在", 404),
    ATTRIBUTE_SEARCH_INVALID(40036, "搜索条件不合法", 400),
    TAXONOMY_TERM_NOT_FOUND(40433, "词条不存在", 404),
    TAXONOMY_TERM_PARENT_INVALID(40037, "父词条不合法（不存在/跨域/成环/超深度）", 400),
    TAXONOMY_TERM_HAS_CHILDREN(40922, "存在子词条，无法删除", 409),

    // ========== 应用面板 / SSO 启动（415xx） ==========
    // 用户端 launch 链路（app-protocol-adapter Task 5）：协议不可启动（未支持协议、
    // LINK 未配链接等）直接业务异常，替代旧版静默 launchUrl=null 语义。
    APPLICATION_NOT_LAUNCHABLE(40038, "应用不可启动", 400),

    // ========== AI 能力（416xx，permission-description-ai P1） ==========
    AI_NOT_CONFIGURED(40039, "AI 生成功能未配置", 400),
    AI_GENERATION_FAILED(50201, "AI 生成失败", 502),

    // ========== 任务中心 job（417xx，job-center 2026-10-17） ==========
    // sysv1/jobs 管理面 + 实例层 + 手动触发通道的业务失败。
    JOB_NOT_FOUND(40434, "任务定义不存在", 404),
    JOB_INSTANCE_NOT_FOUND(40435, "任务实例不存在", 404),
    JOB_HANDLER_ALREADY_EXISTS(40923, "执行器 handler_name 已存在", 409),
    JOB_DISABLED(40924, "任务已停用，无法手动触发", 409),
    JOB_INSTANCE_IDEM_CONFLICT(40925, "实例幂等键冲突（kind+idem_key 已存在）", 409),
    JOB_CRON_INVALID(40040, "CRON 表达式不合法", 400),
    JOB_KIND_MISMATCH(40041, "调度类型与 cron/interval 参数不匹配", 400),
    JOB_FIELD_IMMUTABLE(40042, "任务身份字段不可修改（handler_name/kind/trigger_policy）", 400),
    JOB_INSTANCE_TERMINAL(40043, "实例已终态，不可再变更状态", 400),
    JOB_LIFECYCLE_UNSUPPORTED(40044, "该类型实例暂不支持此操作", 400),
    JOB_CLAIM_KINDS_EMPTY(40045, "认领的实例种类列表不能为空", 400),

    // ========== 系统错误 5xxxx ==========
    SYSTEM_ERROR(50001, "System error", 500),
    SERVICE_UNAVAILABLE(50301, "Service unavailable", 503),
    DATABASE_ERROR(50002, "Database error", 500),
    CACHE_ERROR(50003, "Cache error", 500),
    EXTERNAL_SERVICE_ERROR(50202, "External service error", 502),

    // ========== 多租户隔离（40xxx） ==========
    // 租户隔离是 AGENTS.md 硬规则：弱化 tenant_id / space_id 边界即回归。
    // 这组错误码覆盖 P0 多租户中心化过滤方案引入的两个失败路径：
    //   - TENANT_MISMATCH：JWT tenant 与请求声明的 tenant 不一致（SpaceContextFilter 拦）
    //   - TENANT_FILTER_VIOLATION：jOOQ 查询绕过 tenant 谓词（VisitListener 拦，fail-closed）
    TENANT_MISMATCH(40315, "Tenant in token does not match request tenant", 403),
    TENANT_FILTER_VIOLATION(40316, "Query bypassed tenant isolation filter", 403),
    TENANT_CONTEXT_REQUIRED(40122, "Tenant context required but not resolved", 401);

    /**
     * R6 problem+json 业务码（snake_case string，= 枚举名小写）。
     * 程序判别唯一依据：wire `code` 字段出此值；装配期由 UiamProblemContractConfiguration
     * 连同 httpStatus/文案注册进 unilibs-rest ProblemRegistry（未注册码出口兜底 502，必注册）。
     * [code]（int）保留为日志/审计关联键，不再出网。
     */
    val problemCode: String get() = name.lowercase()

    companion object {

        /**
         * 2026-10-03 错误码重分段（基线 R2 §八.4：5 位 = HTTP 三位 + 业务子码两位）前的
         * 旧类别制码（1xxxx 认证 / 2xxxx 授权 / 3xxxx 资源 / 4xxxx 业务 / 5xxxx 系统）。
         * 兼容窗口：fromCode 先查新码、兜底旧码；窗口结束后删除本表。
         * 注：与新码撞号的旧码（如旧 40002/40003 已重定义为 400 段新枚举）优先按新码解析，
         * 不再走兜底——当前 ErrorCodeEnum.fromCode 无生产调用方，此表仅作防御性解析。
         */
        private val LEGACY_CODES: Map<Int, ErrorCodeEnum> = mapOf(
        10001 to AUTHENTICATION_FAILED,
        10002 to INVALID_CREDENTIALS,
        10003 to ACCOUNT_DISABLED,
        10004 to ACCOUNT_LOCKED,
        10005 to ACCOUNT_EXPIRED,
        10006 to CREDENTIALS_EXPIRED,
        10010 to TOKEN_INVALID,
        10011 to TOKEN_EXPIRED,
        10012 to TOKEN_REVOKED,
        10013 to REFRESH_TOKEN_INVALID,
        10020 to MFA_REQUIRED,
        10021 to MFA_CODE_INVALID,
        10030 to CAPTCHA_REQUIRED,
        10031 to CAPTCHA_INVALID,
        10040 to VERIFICATION_CODE_INVALID,
        10041 to VERIFICATION_CODE_EXPIRED,
        10050 to NOT_IMPLEMENTED,
        20001 to ACCESS_DENIED,
        20002 to INSUFFICIENT_PERMISSIONS,
        20003 to ROLE_NOT_FOUND,
        20004 to PERMISSION_NOT_FOUND,
        20005 to PERMISSION_ALREADY_EXISTS,
        20006 to PERMISSION_UPDATE_DENIED,
        20007 to PERMISSION_DELETE_DENIED,
        20008 to PERMISSION_HAS_CHILDREN,
        20010 to SCOPE_INSUFFICIENT,
        20021 to ABAC_POLICY_NOT_FOUND,
        20022 to ABAC_POLICY_CONDITION_INVALID,
        20023 to ABAC_POLICY_NAME_DUPLICATED,
        20024 to ACL_ENTRY_NOT_FOUND,
        20025 to AUTHZ_MODEL_UNSUPPORTED,
        20026 to ROLE_CONFLICT_NOT_FOUND,
        20027 to ROLE_CONFLICT_DUPLICATED,
        20028 to ROLE_CONFLICT_ROLES_INVALID,
        20029 to ROLE_CONFLICT_SSD_VIOLATION,
        20030 to ROLE_PARENT_INVALID,
        20031 to ROLE_PARENT_CYCLE,
        20032 to ROLE_HAS_CHILDREN,
        20033 to ROLE_CARDINALITY_EXCEEDED,
        30001 to RESOURCE_NOT_FOUND,
        30002 to USER_NOT_FOUND,
        30003 to CLIENT_NOT_FOUND,
        30004 to TENANT_NOT_FOUND,
        30005 to ORGANIZATION_NOT_FOUND,
        30006 to SPACE_NOT_FOUND,
        30007 to TENANT_DISABLED,
        30008 to IDENTITY_NOT_FOUND,
        30009 to MEMBERSHIP_NOT_FOUND,
        30010 to RESOURCE_ALREADY_EXISTS,
        30011 to USER_ALREADY_EXISTS,
        30012 to IDENTITY_ALREADY_EXISTS,
        30013 to MEMBERSHIP_ALREADY_EXISTS,
        30014 to CREDENTIAL_INVALID,
        30015 to CREDENTIAL_NOT_FOUND,
        30020 to LOGIN_FAILED,
        30016 to API_KEY_NOT_FOUND,
        30017 to API_KEY_EXPIRED,
        30018 to API_KEY_REVOKED,
        30019 to API_KEY_LIMIT_EXCEEDED,
        30027 to CONNECTOR_NOT_FOUND,
        30021 to CONNECTOR_NOT_ENABLED,
        30022 to CONNECTOR_CONFIG_INVALID,
        30023 to CONNECTOR_AUTH_FAILED,
        30024 to SOCIAL_IDENTITY_NOT_FOUND,
        30025 to SOCIAL_IDENTITY_ALREADY_BOUND,
        30026 to SOCIAL_IDENTITY_BIND_FAILED,
        30030 to AGENT_NOT_FOUND,
        30031 to AGENT_TEMPLATE_NOT_FOUND,
        30032 to AGENT_TEMPLATE_IN_USE,
        30033 to AGENT_LIFECYCLE_INVALID,
        30034 to AGENT_AIC_STATUS_INVALID,
        30035 to AGENT_OWNER_REQUIRED,
        30036 to AGENT_DELEGATION_NOT_ALLOWED,
        30037 to AGENT_DELEGATION_DEPTH_EXCEEDED,
        30038 to AGENT_EXTERNAL_MAPPING_CONFLICT,
        30039 to AGENT_CODE_DUPLICATED,
        10060 to NO_TENANT_MEMBERSHIP,
        10061 to MULTIPLE_TENANTS,
        40001 to BUSINESS_ERROR,
        40002 to VALIDATION_ERROR,
        40003 to INVALID_PARAMETER,
        40004 to OPERATION_NOT_ALLOWED,
        40010 to PASSWORD_POLICY_VIOLATION,
        40011 to PASSWORD_SAME_AS_OLD,
        40012 to PASSWORD_MISMATCH,
        40020 to LOGIN_LIMIT_EXCEEDED,
        40021 to RATE_LIMIT_EXCEEDED,
        40022 to QUOTA_EXCEEDED,
        40030 to FEATURE_DISABLED,
        40040 to INVITATION_NOT_FOUND,
        40041 to INVITATION_EXPIRED,
        40042 to INVITATION_MAX_USES_EXCEEDED,
        40043 to INVITATION_EMAIL_MISMATCH,
        41001 to ANNOUNCEMENT_NOT_FOUND,
        41002 to ANNOUNCEMENT_ALREADY_PUBLISHED,
        41010 to NOTIFY_TEMPLATE_NOT_FOUND,
        41011 to NOTIFY_TEMPLATE_CODE_DUPLICATED,
        41012 to NOTIFY_TEMPLATE_RENDER_FAILED,
        41020 to WEBHOOK_NOT_FOUND,
        41021 to WEBHOOK_DELIVERY_NOT_FOUND,
        41101 to TAG_NOT_FOUND,
        41102 to TAG_NAME_DUPLICATED,
        41103 to TAG_ALREADY_BOUND,
        41201 to ONE_TIME_TOKEN_INVALID,
        41202 to ONE_TIME_TOKEN_EXPIRED,
        41203 to ONE_TIME_TOKEN_CONSUMED,
        41204 to ONE_TIME_TOKEN_REVOKED,
        41301 to SYSTEM_CONFIG_NOT_FOUND,
        41302 to SYSTEM_CONFIG_KEY_DUPLICATED,
        41303 to SYSTEM_CONFIG_SYSTEM_IMMUTABLE,
        41310 to SENSITIVE_WORD_NOT_FOUND,
        41311 to SENSITIVE_WORD_DUPLICATED,
        41312 to SENSITIVE_HIT,
        41320 to IP_RULE_NOT_FOUND,
        41321 to IP_RULE_DUPLICATED,
        41322 to IP_BLOCKED,
        41330 to SECURITY_ALERT_NOT_FOUND,
        41340 to PASSWORD_HISTORY_VIOLATION,
        41401 to ATTRIBUTE_NOT_FOUND,
        41402 to ATTRIBUTE_KEY_DUPLICATED,
        41403 to ATTRIBUTE_VALUE_INVALID,
        41404 to ATTRIBUTE_NOT_FILTERABLE,
        41405 to ATTRIBUTE_OPTION_NOT_FOUND,
        41406 to ATTRIBUTE_PERMISSION_DENIED,
        41407 to ATTRIBUTE_NOT_EDITABLE,
        41408 to USER_FILTER_NOT_FOUND,
        41409 to ATTRIBUTE_SEARCH_INVALID,
        41410 to TAXONOMY_TERM_NOT_FOUND,
        41411 to TAXONOMY_TERM_PARENT_INVALID,
        41412 to TAXONOMY_TERM_HAS_CHILDREN,
        41501 to APPLICATION_NOT_LAUNCHABLE,
        41601 to AI_NOT_CONFIGURED,
        41602 to AI_GENERATION_FAILED,
        50002 to SERVICE_UNAVAILABLE,
        50003 to DATABASE_ERROR,
        50004 to CACHE_ERROR,
        50005 to EXTERNAL_SERVICE_ERROR,
        40301 to TENANT_MISMATCH,
        40302 to TENANT_FILTER_VIOLATION,
        40303 to TENANT_CONTEXT_REQUIRED,
        )

        fun fromCode(code: Int): ErrorCodeEnum? {
            return entries.find { it.code == code } ?: LEGACY_CODES[code]
        }
    }
}
