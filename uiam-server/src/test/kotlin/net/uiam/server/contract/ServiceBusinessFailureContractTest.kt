package net.uiam.server.contract

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File

/**
 * 服务层业务失败出口守卫（R18 第二波，项目规则见 API 契约约定 §十八）。
 *
 * 控制器收口（[ControllerBusinessFailureContractTest]）之后，服务 / 仓储 / 校验器里直接抛的
 * `IllegalArgumentException` / `IllegalStateException` / `require()` / `RuntimeException` /
 * `UnsupportedOperationException` 同样没有出口映射，用户可触发的业务失败一律落 500 `internal`。
 * 规则：请求内容可触发的业务失败必须经 `throwError(ErrorCodeEnum, …)` 出明确的业务码。
 *
 * 保留裸异常的只有两类，登记在 [internalInvariants]，按「文件 → 文案片段」放行、每条写明理由：
 * (1) **内部不变量**——正确数据下不可能发生的编程 / 数据 / 配置错误，500 才是正确语义；
 * (2) **上游已转换**——抛出点位于调用方的捕获 - 转换范围之内，裸异常逃不到统一出口。
 *
 * 范围：`src/main/kotlin` 下除 `*Controller.kt`（由控制器守卫负责）之外的全部源码。
 * `NoSuchElementException` 由统一出口映射为 404 `not_found`（标准码，不落 500），不在禁止范围。
 */
class ServiceBusinessFailureContractTest {

    /**
     * 允许保留裸异常的位点：登记键（见 [keyOf]）→ 该文件内允许的文案片段。
     *
     * 新增例外须在条目旁写明为何是内部不变量或上游已转换；不允许静默新增。
     * 2026-12-02 逐处核对的结论见各条注释。
     */
    private val internalInvariants: Map<String, Set<String>> = mapOf(

        // CRC 校验值域：值由本类按 16 位掩码计算，请求内容无法越界：AicCodec.kt
        "uiam-agent/uiam-agent-api/agent/identity/aic/AicCodec.kt" to setOf(
            "值 \$value 超出 16 位 CRC 值域",
        ),
        // 自有重载方法的调用（check(jwt, null)），不是 kotlin.check：McpAccessGuard.kt
        "uiam-agent/uiam-agent-biz/agent/security/McpAccessGuard.kt" to setOf(
            "fun check(jwt: Jwt): String? = check(jwt, null)",
        ),
        // LLM 输出解析；AgentToolCallDigestService.completeWithRetry 已包：AgentToolCallDigestParser.kt
        "uiam-agent/uiam-agent-biz/agent/service/impl/AgentToolCallDigestParser.kt" to setOf(
            "LLM 输出缺少非空 digest",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 校验 LLM 输出长度；上游逐项标记 failed，不落 500：AgentToolDescriptionPromptBuilder.kt
        "uiam-agent/uiam-agent-biz/agent/service/impl/AgentToolDescriptionPromptBuilder.kt" to setOf(
            "工具描述长度不合法",
        ),
        // parse()/keyword() 捕获 IAE → INVALID_PARAMETER（400）：AuditLogRsqlFilterAdapter.kt
        "uiam-audit/uiam-audit-biz/audit/search/AuditLogRsqlFilterAdapter.kt" to setOf(
            "Invalid audit_type value: \$raw",
            "Invalid action value: \$raw",
            "Invalid target_id value: \$raw",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：AlertInvestigationParser.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/AlertInvestigationParser.kt" to setOf(
            "LLM 输出缺少非空 summary",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：AuditNaturalQueryParser.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/AuditNaturalQueryParser.kt" to setOf(
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：IdentityNaturalQueryParser.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/IdentityNaturalQueryParser.kt" to setOf(
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // Kotlin 智能转换辅助：前面显式守卫已排除 null：IdentityNaturalQueryService.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/IdentityNaturalQueryService.kt" to setOf(
            "requireNotNull(spec.keyword)",
            "requireNotNull(a.second)",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：SecurityDigestParser.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/SecurityDigestParser.kt" to setOf(
            "LLM 输出缺少非空 digest",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：UserActivityDigestParser.kt
        "uiam-audit/uiam-audit-biz/audit/service/impl/UserActivityDigestParser.kt" to setOf(
            "LLM 输出缺少非空 findings",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 启动期配置校验（enabled 但 origins 为空拒绝启动）：CorsProperties.kt
        "uiam-authn/uiam-authn-biz/authn/config/CorsProperties.kt" to setOf(
            "uiam.security.cors.enabled=true 但 allowed-origins 为空：",
        ),
        // 库内字符串 → 枚举反序列化，值来自数据库：ApplicationKeyEntity.kt
        "uiam-authn/uiam-authn-biz/authn/domain/entity/ApplicationKeyEntity.kt" to setOf(
            "Invalid key status: \$value",
            "Invalid key type: \$value",
        ),
        // AFTER_COMMIT 监听器读刚落库应用的雪花 id；异常被同方法捕获仅记日志：ApplicationKeyGenerationListener.kt
        "uiam-authn/uiam-authn-biz/authn/listener/ApplicationKeyGenerationListener.kt" to setOf(
            "Application internal ID not available: \${event.applicationId}",
        ),
        // tenantId 由 UserContext.requireTenantId() 转写（Long 不可能格式错）；Resp 映射时 uuid 为空：ApplicationAdminServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/ApplicationAdminServiceImpl.kt" to setOf(
            "租户ID格式错误",
            "应用UUID为空: \${id ?: ",
        ),
        // key 行缺 appId 属库内数据缺陷；生成密钥后的 PEM 解析 / 签名往返是自检：ApplicationKeyRotationService.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/ApplicationKeyRotationService.kt" to setOf(
            "Application key missing appId: \${oldKey.kid}",
            "Generated private key PEM is not parseable for app \$appId",
            "Generated public key PEM is not parseable for app \$appId",
            "Generated key pair fails sign/verify round-trip for app \$appId",
        ),
        // Resp 映射时应用 uuid 为空（列 NOT NULL + 默认 uuidv7）：ApplicationServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/ApplicationServiceImpl.kt" to setOf(
            "应用UUID为空: \${entity.id ?: ",
        ),
        // 查回的 space / 关联记录内部 id、uuid 为空：ApplicationSpaceServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/ApplicationSpaceServiceImpl.kt" to setOf(
            "空间内部ID缺失: \$spaceId",
            "应用空间关联UUID为空: \${entity.id ?: ",
        ),
        // 刚生成哈希的自检失败，服务端缺陷；透传迁移刚建行 / 刚查回的凭证行雪花 id 为空属库内缺陷：CredentialBaseServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/CredentialBaseServiceImpl.kt" to setOf(
            "密码加密验证失败",
            "新凭证缺少内部 id",
            "存量凭证缺少内部 id",
        ),
        // Membership 行 uuid 为空：RegisterServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/RegisterServiceImpl.kt" to setOf(
            "Membership UUID 为空: \${membership.id ?: ",
        ),
        // 一次性密码生成（D3）：四类齐备的 16 位随机串统计上恒过两套校验，重试 128 次仍失败
        // 只能是服务端缺陷（策略/字符集被改动），500 才是正确语义：OneTimePasswordGenerator.kt
        "uiam-authn/uiam-authn-biz/authn/onetime/OneTimePasswordGenerator.kt" to setOf(
            "one-time password generation failed policy validation",
        ),
        // tenantId 由 UserContext.requireTenantId() 转写：RegistrationTokenServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/RegistrationTokenServiceImpl.kt" to setOf(
            "租户ID格式错误",
        ),
        // tokenGenerator 装配缺陷，请求内容无法触发：TokenServiceImpl.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/TokenServiceImpl.kt" to setOf(
            "Failed to generate access token",
            "Generated token is not a JWT",
            "Failed to generate refresh token",
        ),
        // consent 行指向不存在的 registered client（孤儿数据）：UiamOAuth2AuthorizationConsentService.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/UiamOAuth2AuthorizationConsentService.kt" to setOf(
            "Registered client not found: \$clientId",
        ),
        // save() 更新分支刚解析出的 id 回查缺行（并发 / 数据缺陷）：UiamOAuth2AuthorizationService.kt
        "uiam-authn/uiam-authn-biz/authn/service/impl/UiamOAuth2AuthorizationService.kt" to setOf(
            "OAuth2Authorization 不存在: \$existingId",
        ),
        // yml trusted-proxies 解析；唯一调用方捕获后告警并忽略：QrClientIpResolver.kt
        "uiam-authn/uiam-authn-biz/authn/support/QrClientIpResolver.kt" to setOf(
            "非法 CIDR: \$cidr",
            "非法前缀长度: \$cidr",
        ),
        // 内部工具：调用方全传字面量 2048：RsaKeyGenerator.kt
        "uiam-authn/uiam-authn-biz/authn/util/RsaKeyGenerator.kt" to setOf(
            "Key size must be 2048 or 4096, but got \$keySize",
        ),
        // init 块启动期校验：AuthorizationModel type 重复注册：PolicyDecisionServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/engine/PolicyDecisionServiceImpl.kt" to setOf(
            "AuthorizationModel type 冲突，一个类型只允许一个实现: \$duplicated",
        ),
        // 紧前一行已 filter 掉 id 为 null 的元素，死守卫：SodConstraintService.kt
        "uiam-authz/uiam-authz-biz/authz/engine/SodConstraintService.kt" to setOf(
            "requireNotNull(it.id)",
        ),
        // 派生表字段按别名取引用，仅 SQL 别名写错（代码缺陷）触发：PermissionUsageAnalysisRepository.kt
        "uiam-authz/uiam-authz-biz/authz/repository/PermissionUsageAnalysisRepository.kt" to setOf(
            "派生表 \${table.name} 缺少字段 \$name",
        ),
        // 派生表字段按别名取引用，仅 SQL 别名写错（代码缺陷）触发：RoleMiningRepository.kt
        "uiam-authz/uiam-authz-biz/authz/repository/RoleMiningRepository.kt" to setOf(
            "派生表 \${table.name} 缺少字段 \$name",
        ),
        // 注解配置校验：开发者漏配 column/deptColumn 才触发，与请求无关：DataPermissionAspect.kt
        "uiam-authz/uiam-authz-biz/authz/security/DataPermissionAspect.kt" to setOf(
            "@RequiresDataPermission 配置错误：scope=SELF 需要声明 column",
            "@RequiresDataPermission 配置错误：scope=\${scope.type} 需要声明 column/deptColumn 或 orgArgIndex",
        ),
        // 查回的菜单雪花 id / uuid 为空：MenuService.kt
        "uiam-authz/uiam-authz-biz/authz/service/MenuService.kt" to setOf(
            "菜单内部ID缺失: \$identifier",
            "菜单UUID为空: \${this.id ?: ",
            "父菜单UUID为空: \$parentId",
        ),
        // policy 行 tenant_id NOT NULL：AbacPolicyServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/AbacPolicyServiceImpl.kt" to setOf(
            "requireNotNull(existing.tenantId)",
        ),
        // requireEntity().checked() 之后的不可达双重守卫：AclEntryServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/AclEntryServiceImpl.kt" to setOf(
            "requireNotNull(entity.resourceType)",
            "requireNotNull(existing.tenantId)",
            "requireNotNull(existing.resourceType)",
        ),
        // 按 uuid 查回的空间雪花 id 为空；target 已由前一行的 throwError 排除：AuthzModelBindingServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/AuthzModelBindingServiceImpl.kt" to setOf(
            "空间内部ID缺失: \$spaceUuid",
            "requireNotNull(target)",
        ),
        // 校验 LLM 输出长度；PermissionExplanationService.completeWithRetry 已包：PermissionExplanationPromptBuilder.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/PermissionExplanationPromptBuilder.kt" to setOf(
            "解释文本长度不合法",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：PermissionRecommendationParser.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/PermissionRecommendationParser.kt" to setOf(
            "LLM 输出缺少非空 summary",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 角色 / 权限行 uuid 为空（列 NOT NULL）：PermissionServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/PermissionServiceImpl.kt" to setOf(
            "角色UUID为空: \${entity.id ?: ",
            "权限UUID为空: \${entity.id ?: ",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：RoleChangeImpactParser.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/RoleChangeImpactParser.kt" to setOf(
            "LLM 输出缺少非空 impact_summary",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 查回的角色行雪花 id 为空：RoleConflictService.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/RoleConflictService.kt" to setOf(
            "requireNotNull(role.id)",
        ),
        // 角色行 tenant_id / uuid 为空；page(tenantId…) 全仓无生产调用方：RoleServiceImpl.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/RoleServiceImpl.kt" to setOf(
            "角色租户ID为空: \$id",
            "租户ID不能为空",
            "角色UUID为空: \${entity.id ?: ",
        ),
        // LLM 输出解析；调用方 completeWithRetry 已包：RoleSlimmingParser.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/RoleSlimmingParser.kt" to setOf(
            "LLM 输出缺少非空 summary",
        ),
        // 校验 LLM 输出长度；RoleSummaryGenerationService.completeWithRetry 已包：RoleSummaryPromptBuilder.kt
        "uiam-authz/uiam-authz-biz/authz/service/impl/RoleSummaryPromptBuilder.kt" to setOf(
            "角色描述长度不合法",
        ),
        // membership 由 verify 前置排除 null/缺租户后按雪花 PK 回查（findMembershipByIdUnscoped），PK 列非空：PassThroughPasswordVerifier.kt
        "uiam-bridge/uiam-bridge-biz/bridge/auth/PassThroughPasswordVerifier.kt" to setOf(
            "requireNotNull(membership.id)",
        ),
        // source 由 guard.requireBound 按 uuid 查回，identity_identity_sources.tenant_id 列 NOT NULL：OrgSyncHandler.kt
        "uiam-bridge/uiam-bridge-biz/bridge/sync/OrgSyncHandler.kt" to setOf(
            "requireNotNull(source.tenantId)",
        ),
        // source 由 guard.requireBound 按 uuid 查回，identity_identity_sources.tenant_id 列 NOT NULL：PermissionSyncHandler.kt
        "uiam-bridge/uiam-bridge-biz/bridge/sync/PermissionSyncHandler.kt" to setOf(
            "requireNotNull(source.tenantId)",
        ),
        // source 由 guard.requireBound 按 uuid 查回，identity_identity_sources.tenant_id 列 NOT NULL：RoleSyncHandler.kt
        "uiam-bridge/uiam-bridge-biz/bridge/sync/RoleSyncHandler.kt" to setOf(
            "requireNotNull(source.tenantId)",
        ),
        // source 由 guard.requireBound 按 uuid 查回，identity_identity_sources.tenant_id 列 NOT NULL：UserSyncHandler.kt
        "uiam-bridge/uiam-bridge-biz/bridge/sync/UserSyncHandler.kt" to setOf(
            "requireNotNull(source.tenantId)",
        ),
        // source 由 requireBound 按 uuid 查回（PK 列非空）；member.id 已由上一行 throwError(RESOURCE_NOT_FOUND) 排除，不可达双重守卫：BridgeSubjectResolveService.kt
        "uiam-bridge/uiam-bridge-biz/bridge/service/BridgeSubjectResolveService.kt" to setOf(
            "requireNotNull(source.id)",
            "requireNotNull(member.id)",
        ),
        // task / source 均按 uuid 查回（requireTaskOfSource / requireSidecarSource——后者已对 id==null throwError），PK 列非空：BridgeSyncTaskService.kt
        "uiam-bridge/uiam-bridge-biz/bridge/service/BridgeSyncTaskService.kt" to setOf(
            "requireNotNull(task.id)",
            "requireNotNull(source.id)",
        ),
        // 启动期 opt-in 配置 fail-closed 校验（缺陷拒绝启动即目标行为，不落 HTTP 出口），
        // 与下方 UiamCryptoConfiguration 的启动期守卫同类：EmbeddedModeProperties.kt
        "uiam-core/uiam-core-api/core/config/EmbeddedModeProperties.kt" to setOf(
            "check(tenantCode != RESERVED_TENANT_CODE)",
            "check(TENANT_CODE_PATTERN.matches(tenantCode))",
            "check(ADMIN_USERNAME_PATTERN.matches(adminUsername))",
            "check(adminPassword.length in 8..100)",
            "check(BROKER_CLIENT_ID_PATTERN.matches(brokerClientId))",
            "check(brokerClientSecret.length >= 32)",
            "check(!webhookSecret.isNullOrBlank() && webhookSecret.length >= 16)",
        ),
        // 上游 LLM 网关返回畸形响应；调用方 completeWithRetry 已包成 AI_GENERATION_FAILED：OpenAiCompatibleLlmClient.kt
        "uiam-core/uiam-core-biz/core/ai/OpenAiCompatibleLlmClient.kt" to setOf(
            "LLM 响应缺少 choices[0].message.content: \${rawJson.take(200)}",
        ),
        // 启动期主密钥配置校验（缺失 / 非法 / 同值拒绝启动）：UiamCryptoConfiguration.kt
        "uiam-core/uiam-core-biz/core/crypto/UiamCryptoConfiguration.kt" to setOf(
            "?: throw IllegalStateException(MASTER_KEY_INVALID_MESSAGE)",
            "?: throw IllegalStateException(BLIND_INDEX_KEY_INVALID_MESSAGE)",
            "throw IllegalStateException(SAME_KEY_INVALID_MESSAGE)",
        ),
        // 装配缺陷哨兵：加密层未装配，装配早于任何请求：UiamCryptoHolder.kt
        "uiam-core/uiam-core-biz/core/crypto/UiamCryptoHolder.kt" to setOf(
            "UIAM 加密层未装配",
        ),
        // 行映射守卫：findByInternalIds 的查询条件即 INTERNAL_ID IN (…)，列 NOT NULL，读到 null 属库内缺陷：IdentitySourceBindingRepository.kt
        "uiam-core/uiam-core-biz/core/repository/IdentitySourceBindingRepository.kt" to setOf(
            "requireNotNull(it.internalId)",
        ),
        // 扩展字段 token 的 SQL 注入守卫：唯一来源 AttributeValueValidator 已按 ^f_\d+$ 校验：MembershipRepository.kt
        "uiam-core/uiam-core-biz/core/repository/MembershipRepository.kt" to setOf(
            "illegal extension token",
        ),
        // 行映射守卫：NOT NULL 列读到 null 即数据 / 迁移缺陷：SpaceInvitationRepository.kt
        "uiam-core/uiam-core-biz/core/repository/SpaceInvitationRepository.kt" to setOf(
            "Space invitation space_id 为空",
            "Space invitation tenant_id 为空",
            "Space invitation code 为空",
        ),
        // 编译器已逐项校验后的穷举守卫（调用方对 between / contains 的值个数已 throwError）：JsonPredicates.kt
        "uiam-core/uiam-core-biz/core/search/JsonPredicates.kt" to setOf(
            "illegal extension token",
            "text compare 不支持 between，调用方用 in",
            "between 需要两个值",
            "contains 需要至少一个值",
        ),
        // 全部位于 parse()/keyword()/sort() 捕获 IAE 的编译闭包内 → INVALID_PARAMETER：MembershipRsqlFilterAdapter.kt
        "uiam-core/uiam-core-biz/core/search/MembershipRsqlFilterAdapter.kt" to setOf(
            "\$selector 过滤值不能为空",
            "\$selector 仅支持精确等值（==/!=/=in=/=out=），不支持 *v* 模糊匹配",
            "\$selector supports == != =in= =out= only",
            "Unknown blind index selector: \$selector",
            "\$selector 过滤值归一后为空",
        ),
        // LLM 输出解析；MemberTagSuggestionService.completeWithRetry 已包：MemberTagSuggestionParser.kt
        "uiam-core/uiam-core-biz/core/service/attribute/MemberTagSuggestionParser.kt" to setOf(
            "LLM 输出缺少 tags 数组",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 迁移 runner（启动期 / 内部工具），受控实参：TagToAttributeMigrationRunner.kt
        "uiam-core/uiam-core-biz/core/service/attribute/TagToAttributeMigrationRunner.kt" to setOf(
            "新建迁移字段必须预生成 fieldId（传入 newFieldId）",
        ),
        // identity / membership 行 uuid 为空：IdentityBaseServiceImpl.kt
        "uiam-core/uiam-core-biz/core/service/identity/impl/IdentityBaseServiceImpl.kt" to setOf(
            "Identity UUID 为空: \${entity.id ?: ",
            "Membership UUID 为空: \${entity.id ?: ",
        ),
        // membership 行 uuid 为空：MembershipBaseServiceImpl.kt
        "uiam-core/uiam-core-biz/core/service/identity/impl/MembershipBaseServiceImpl.kt" to setOf(
            "Membership UUID 为空: \${entity.id ?: ",
        ),
        // LLM 输出解析；OffboardingChecklistService.completeWithRetry 已包：OffboardingChecklistParser.kt
        "uiam-core/uiam-core-biz/core/service/impl/OffboardingChecklistParser.kt" to setOf(
            "LLM 输出缺少非空 summary",
            "LLM 输出不是合法 JSON 对象: \${e.message}",
        ),
        // 配置行 uuid 为空：TenantConfigServiceImpl.kt
        "uiam-core/uiam-core-biz/core/service/impl/system/TenantConfigServiceImpl.kt" to setOf(
            "TenantConfig UUID 为空: \${entity.id ?: ",
        ),
        // init 期主密钥校验、派生长度断言；解密失败只能是存量密文损坏或换钥：SecretEncryptionService.kt
        "uiam-core/uiam-core-biz/core/service/security/SecretEncryptionService.kt" to setOf(
            "Missing required environment variable \$MASTER_KEY_ENV: ",
            "主密钥派生长度异常",
            "非本服务密文格式: \${value.take(8)}...",
            "密文 base64 解码失败",
            "密文长度不足",
            "密文解密失败（密钥不符或已损坏）",
        ),
        // 内部 job 实参，服务端受控调用：UuidBackfillService.kt
        "uiam-core/uiam-core-biz/core/service/system/UuidBackfillService.kt" to setOf(
            "batchSize must be greater than 0",
        ),
        // transitionTo 在生产代码无调用方（服务层走 canTransitionTo + throwError）：SpaceStateMachine.kt
        "uiam-core/uiam-core-biz/core/statemachine/SpaceStateMachine.kt" to setOf(
            "Cannot transition from \$currentStatus to \$targetStatus. ",
        ),
        // transitionTo 在生产代码无调用方（服务层走 canTransitionTo + throwError）：TenantStateMachine.kt
        "uiam-core/uiam-core-biz/core/statemachine/TenantStateMachine.kt" to setOf(
            "Cannot transition from \$currentStatus to \$targetStatus. ",
        ),
        // 组织行 uuid 为空：OrganizationConvert.kt
        "uiam-dept/uiam-dept-biz/dept/domain/convert/OrganizationConvert.kt" to setOf(
            "Organization UUID 为空: \${entity.id ?: ",
        ),
        // 组织行雪花 id / 路径为空；path 由本服务用内部 id 拼接，段非数字即数据损坏：OrganizationServiceImpl.kt
        "uiam-dept/uiam-dept-biz/dept/service/impl/OrganizationServiceImpl.kt" to setOf(
            "组织内部ID为空",
            "组织ID不能为空",
            "无效的祖先ID: \$it",
            "组织路径为空: \${entity.id ?: ",
        ),
        // 用户组行 uuid 为空：UserGroupServiceImpl.kt
        "uiam-dept/uiam-dept-biz/dept/service/impl/UserGroupServiceImpl.kt" to setOf(
            "用户组UUID为空: \${entity.id ?: ",
        ),
        // init 块：适配器 id 重复注册（DI 装配错误）：GatewayAdapterRegistry.kt
        "uiam-gateway/uiam-gateway-biz/gateway/GatewayAdapterRegistry.kt" to setOf(
            "重复的网关适配器 id: \$duplicates",
        ),
        // 零依赖纯函数适配器，前置条件以 IAE 表达；GatewayAdminController 在管理 API 边界翻译为 VALIDATION_ERROR（400）：HigressGatewayAdapter.kt
        "uiam-gateway/uiam-gateway-higress/gateway/higress/HigressGatewayAdapter.kt" to setOf(
            "路由名重复: \${routeNames.groupBy { it }.filterValues { it.size > 1 }.keys}",
            "decisionEndpointUrl 缺少 host: \${input.decisionEndpointUrl}",
        ),
        // Plain 只被适配器以固定枚举常量构造，纯内部不变量：YamlEmitter.kt
        "uiam-gateway/uiam-gateway-higress/gateway/higress/YamlEmitter.kt" to setOf(
            "Plain 仅限无引号",
        ),
        // 零依赖契约层（不依赖 core-api）；routeLifecycle 捕获后 → JOB_LIFECYCLE_UNSUPPORTED：JobInstanceLifecyclePort.kt
        "uiam-job/uiam-job-api/job/job/JobInstanceLifecyclePort.kt" to setOf(
            "该类型实例暂不支持取消",
            "该类型实例暂不支持暂停",
            "该类型实例暂不支持恢复",
        ),
        // 归档搬入行数与本批 id 数一致性断言，只可能因库内数据缺陷触发：JobExecutionLogArchiveJobHandler.kt
        "uiam-job/uiam-job-biz/job/executionlog/JobExecutionLogArchiveJobHandler.kt" to setOf(
            "归档搬入行数（\$inserted）与本批 id 数（\${ids.size}）不符，整批回滚",
        ),
        // init 块：生命周期适配器 kind 重复注册（DI 装配错误）：JobInstanceLifecycleRegistry.kt
        "uiam-job/uiam-job-biz/job/service/JobInstanceLifecycleRegistry.kt" to setOf(
            "任务实例生命周期适配器 kind 重复注册：\${port.kind()}",
        ),
        // 用户路径由 DefaultJobAdminService 捕获 IAE → JOB_CRON_INVALID；种子路径要求启动期 fail-fast：JobCronValidator.kt
        "uiam-job/uiam-job-biz/job/support/JobCronValidator.kt" to setOf(
            "CRON 表达式段数须为 6 或 7（秒 分 时 日 月 周 [年]），实际 \${segments.size} 段：\$trimmed",
            "CRON 第 \${index + 1} 段不支持英文缩写 '\$c'（不支持月/星期英文名如 JAN/MON、日 W 后缀；请用数字），整段：\$segment，表达式：\$whole",
            "CRON 第 \${index + 1} 段含不支持字符 '\$c'（仅允许数字与 , - * / ? # L），整段：\$segment，表达式：\$whole",
        ),
        // 未持久化实体误用 storageToken 的防呆断言，调用点前已保证 id 非空：AttributeEntity.kt
        "uiam-metadata/uiam-metadata-biz/metadata/attribute/domain/entity/AttributeEntity.kt" to setOf(
            "field id 未生成",
        ),
        // 已持久化 option 的主键为空：AttributeServiceImpl.kt
        "uiam-metadata/uiam-metadata-biz/metadata/attribute/service/AttributeServiceImpl.kt" to setOf(
            "选项 id 缺失",
        ),
        // 词条按 scope 查回，taxonomy 即查询作用域值：MetadataTaxonomyServiceImpl.kt
        "uiam-metadata/uiam-metadata-biz/metadata/taxonomy/service/MetadataTaxonomyServiceImpl.kt" to setOf(
            "requireNotNull(term.taxonomy)",
        ),
        // 协议能力缺省实现（UnsupportedOperationException），正确配置下不可达：IProtocolProvider.kt
        "uiam-protocol/uiam-protocol-core/protocol/provider/IProtocolProvider.kt" to setOf(
            "Authenticate not supported by this protocol",
            "Token not supported by this protocol",
            "Validate token not supported by this protocol",
            "User info not supported by this protocol",
            "Logout not supported by this protocol",
        ),
        // 库内字符串 → 枚举反序列化，值来自数据库：KeyUseStatusEnum.kt
        "uiam-protocol/uiam-protocol-oidc/protocol/oidc/domain/enums/KeyUseStatusEnum.kt" to setOf(
            "Unknown key use status: \$value",
        ),
        // 启动期种子 handlerName 冲突，fail-fast 是设计：JobSeeder.kt
        "uiam-server/server/job/reconcile/JobSeeder.kt" to setOf(
            "任务种子 handlerName 重复声明（\$previous / \$source）: \${seed.handlerName}",
        ),
        // 初始化过程中刚创建 / 查回的行雪花 id 为空，内置角色 / 租户缺失属部署数据缺陷：SystemInitService.kt
        "uiam-server/server/service/SystemInitService.kt" to setOf(
            "租户创建失败，内部ID为空",
            "角色 UUID 为空",
            "角色内部 ID 为空",
            "默认空间内部ID为空",
            "用户创建失败，内部ID为空",
            "租户ID为空",
            "tenant_admin 内部角色ID为空",
            "space_admin 内部角色ID为空",
            "租户内部ID为空",
            "成员创建失败，ID为空",
            "租户不存在: \$tenantUuid",
            "无法创建或获取默认组织",
        ),
        // 嵌入式自举（spec 2026-12-07 §4.1-5）：同 SystemInitService 的启动期自举口径——
        // 刚创建 / 查回的行雪花 id / uuid 为空、内置角色缺失、Broker SA 成员被删、
        // 库内存在非嵌入租户均属部署数据缺陷，抛成启动失败（fail-closed，绝不带病运行）
        // 才是正确语义；webhook-secret 的 check 是 validateOrThrow（runner 先行调用）
        // 之后的防御性复检，正常路径不可达：EmbeddedBootstrapService.kt
        "uiam-server/server/service/EmbeddedBootstrapService.kt" to setOf(
            "嵌入式自举：租户内部ID为空",
            "嵌入式自举：默认空间内部ID为空",
            "嵌入式自举：管理员成员创建失败（内部ID为空）",
            "内置角色 \${role.code} 内部ID为空",
            "嵌入式自举：登录客户端内部ID为空",
            "嵌入式自举：登录客户端UUID为空",
            "uiam.embedded.webhook-secret 必须与 webhook-url 同时配置",
            "嵌入式自举：已有 webhook 内部ID为空",
            "嵌入式自举：Broker M2M 应用内部ID为空",
            "嵌入式自举：Broker M2M 应用缺少 SERVICE_ACCOUNT 成员",
            "嵌入式单租户模式要求独占数据库：检测到 \${foreign.size} 个非嵌入租户",
        ),
    )

    /** 扫到的主源码文件少于这个数即判定守卫空转（当前全仓 1100+ 个） */
    private val MIN_EXPECTED_FILES = 1000

    /**
     * 裸业务失败的全部形态：显式 throw 与 Kotlin 前置条件函数。
     *
     * 全限定写法一并覆盖（`java.lang.IllegalStateException` / `kotlin.require`），
     * `orElseThrow { IllegalStateException(…) }` 一并禁止。
     * `fun check(` 端点声明与 `xxx.check(` 成员调用不算。已知局限：按行匹配，`throw` 与异常类名
     * 分在两行的写法不在覆盖范围内（全仓现行写法都在同一行）。
     */
    private val rawFailure = Regex(
        """throw\s+(?:java\.lang\.)?Illegal(Argument|State)Exception\(|""" +
            """throw\s+(?:java\.lang\.)?(?:RuntimeException|UnsupportedOperationException)\(|""" +
            """orElseThrow\s*\{\s*(?:java\.lang\.)?(?:Illegal(Argument|State)Exception|RuntimeException)\(|""" +
            """(?<!fun )(?<!\.)(?:kotlin\.)?\b(require|check|error|requireNotNull|checkNotNull)\("""
    )

    /**
     * 未实现能力：一律禁止。`NotImplementedError`（含 `TODO()`）是 `kotlin.Error` 而不是 `Exception`，
     * 统一出口的兜底接不到，会落成 Servlet 容器错误页——未实现的能力必须经
     * `throwError(ErrorCodeEnum.NOT_IMPLEMENTED, …)` 出 501 problem+json。
     */
    private val notImplemented = Regex("""\bTODO\(|\bNotImplementedError\(""")

    private val repoRoot: File
        get() = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .firstOrNull { File(it, "settings.gradle.kts").isFile }
            ?: error("找不到仓库根（settings.gradle.kts）")

    private fun mainSources(controllers: Boolean): List<Pair<File, String>> {
        val root = repoRoot
        return root.walkTopDown()
            .filter { it.isFile && it.extension == "kt" }
            .filter { !it.path.contains("${File.separator}build${File.separator}") }
            .map { it to it.relativeTo(root).path }
            .filter { (_, rel) -> !rel.startsWith(".worktrees") && "/src/main/kotlin/" in "/$rel" }
            .filter { (_, rel) -> controllers == rel.endsWith("Controller.kt") }
            .toList()
    }

    /** 登记键：模块目录 + 包内路径。只用文件名会让跨模块同名文件互相放行。 */
    private fun keyOf(rel: String): String {
        val normalized = rel.replace(File.separatorChar, '/')
        return normalized.substringBefore("/src/main/kotlin/") + "/" + normalized.substringAfter("/net/uiam/")
    }

    @Test
    fun `service code must throw business failures via throwError`() {
        val sources = mainSources(controllers = false)
        assertTrue(
            sources.size >= MIN_EXPECTED_FILES,
            "守卫空转：只扫描到 ${sources.size} 个主源码文件（预期不少于 $MIN_EXPECTED_FILES），请检查 mainSources() 的路径过滤",
        )

        val violations = mutableListOf<String>()
        sources.forEach { (file, rel) ->
            val allowed = internalInvariants[keyOf(rel)].orEmpty()
            val rawLines = file.readLines()
            val code = KotlinSourceLines.strip(rawLines)
            code.forEachIndexed { idx, line ->
                if (!rawFailure.containsMatchIn(line)) return@forEachIndexed
                // 文案常在 throw 的下一行：按命中行及其后两行匹配登记片段
                val window = code.subList(idx, minOf(idx + 3, code.size)).joinToString("\n")
                if (allowed.any { it in window }) return@forEachIndexed
                violations += "$rel:${idx + 1}: ${rawLines[idx].trim()}"
            }
        }

        assertTrue(
            violations.isEmpty(),
            "服务层出现裸业务失败异常（应改为 throwError(ErrorCodeEnum, …)，确属内部不变量或上游已转换的登记进 internalInvariants）：\n" +
                violations.joinToString("\n"),
        )
    }

    @Test
    fun `allow-listed invariants must still exist`() {
        val sourcesByKey = mainSources(controllers = false).groupBy { (_, rel) -> keyOf(rel) }

        val stale = internalInvariants.flatMap { (key, markers) ->
            val texts = sourcesByKey[key].orEmpty().map { (file, _) -> KotlinSourceLines.strip(file.readLines()).joinToString("\n") }
            markers.filter { marker -> texts.none { it.contains(marker) } }
                .map { "$key → \"$it\"" }
        }

        assertTrue(stale.isEmpty(), "internalInvariants 里存在已失效的登记（对应代码已改动，请同步删除）：\n${stale.joinToString("\n")}")
    }

    @Test
    fun `main code must not leave unimplemented capabilities as TODO or NotImplementedError`() {
        val sources = mainSources(controllers = true) + mainSources(controllers = false)
        val violations = mutableListOf<String>()
        sources.forEach { (file, rel) ->
            val rawLines = file.readLines()
            KotlinSourceLines.strip(rawLines).forEachIndexed { idx, line ->
                if (notImplemented.containsMatchIn(line)) violations += "$rel:${idx + 1}: ${rawLines[idx].trim()}"
            }
        }

        assertTrue(
            violations.isEmpty(),
            "主代码里出现未实现能力（kotlin.Error 绕过统一错误出口落容器错误页；应改为 throwError(ErrorCodeEnum.NOT_IMPLEMENTED, …)）：\n" +
                violations.joinToString("\n"),
        )
    }
}
