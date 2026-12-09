package net.uiam.server.contract

import org.junit.jupiter.api.Test
import tools.jackson.databind.PropertyNamingStrategies
import tools.jackson.databind.json.JsonMapper
import tools.jackson.module.kotlin.KotlinModule
import net.uiam.authn.controller.AuthController
import net.uiam.authn.controller.user.MagicLinkRequestResp
import net.uiam.authn.controller.user.MagicLinkVerifyResp
import net.uiam.authn.controller.user.SwitchContextResult
import net.uiam.authn.domain.dto.ApiKeyIntrospectResp
import net.uiam.authn.domain.dto.ApiKeyItemResp
import net.uiam.authn.domain.dto.CreateApiKeyResp
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.domain.resp.AppTemplateResp
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.RegistrationTokenResp
import net.uiam.authn.domain.resp.RegistrationTokenSecretResp
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.domain.resp.CaptchaResp
import net.uiam.authn.domain.resp.LoginOptionsResp
import net.uiam.authn.domain.resp.LoginResp
import net.uiam.authn.domain.resp.MfaFactorResp
import net.uiam.authn.domain.resp.PasswordResetResp
import net.uiam.authn.domain.resp.ProfileResp
import net.uiam.authn.domain.resp.QrLoginSessionResp
import net.uiam.authn.domain.resp.RegisterResp
import net.uiam.authn.domain.resp.TemplateVerifyResp
import net.uiam.authn.domain.resp.TotpSetupResp
import net.uiam.authn.domain.resp.UserAppGroupResp
import net.uiam.authn.domain.resp.UserApplicationResp
import net.uiam.authn.domain.resp.UserContextResp
import net.uiam.authn.domain.resp.UserLoginHistoryResp
import net.uiam.authn.domain.resp.UserOverviewResp
import net.uiam.authn.domain.resp.UserSessionResp
import net.uiam.authn.domain.resp.UserSpaceResp
import net.uiam.authn.domain.resp.UserTenantResp
import net.uiam.authn.domain.resp.WebAuthnCredentialResp
import net.uiam.authn.domain.resp.WebAuthnLoginResp
import net.uiam.authn.domain.resp.WebAuthnRegistrationResp
import net.uiam.audit.domain.resp.AlertInvestigationResp
import net.uiam.audit.domain.resp.AuditNaturalQueryResp
import net.uiam.audit.domain.resp.IdentityNaturalQueryResp
import net.uiam.audit.domain.resp.DepartureSignalResp
import net.uiam.audit.domain.resp.RiskExplanationResp
import net.uiam.audit.domain.resp.RiskLabelResp
import net.uiam.audit.domain.resp.RiskProfileResp
import net.uiam.audit.domain.resp.SecurityDigestResp
import net.uiam.audit.domain.resp.UserActivityDigestResp
import net.uiam.agent.domain.resp.AgentToolCallDigestResp
import net.uiam.authz.domain.resp.PermissionRecommendationResp
import net.uiam.authz.domain.resp.AbacPolicyResp
import net.uiam.authz.domain.resp.AccessRequestResp
import net.uiam.authz.domain.resp.AclEntryResp
import net.uiam.authz.domain.resp.AuthorizationDecisionResp
import net.uiam.authz.domain.resp.AuthzModelBindingPreviewResp
import net.uiam.authz.domain.resp.AuthzModelBindingResp
import net.uiam.authz.domain.resp.RoleConflictResp
import net.uiam.authz.domain.resp.PermissionUsageAnalysisResp
import net.uiam.authz.domain.resp.PermissionUsageSummaryResp
import net.uiam.authz.domain.resp.RolePermissionUsageRowResp
import net.uiam.authz.domain.resp.RoleSlimmingAnalysisResp
import net.uiam.bridge.domain.req.BridgeClaimReq
import net.uiam.bridge.domain.req.BridgeProxyInvokeReq
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.req.BridgeSyncBatchReq
import net.uiam.bridge.domain.req.BridgeSyncTaskCompleteReq
import net.uiam.bridge.domain.req.BridgeSyncTaskCreateReq
import net.uiam.bridge.domain.req.BridgeWritebackAckReq
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.domain.resp.BridgeClaimResp
import net.uiam.bridge.domain.resp.BridgeManifestResp
import net.uiam.bridge.domain.resp.BridgeProxyInvokeResp
import net.uiam.bridge.domain.resp.BridgeSubjectResolveResp
import net.uiam.bridge.domain.resp.BridgeSyncBatchResp
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.domain.resp.BridgeWritebackAckResp
import net.uiam.bridge.domain.resp.IdentitySourceRotateSecretResp
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.req.IdentitySourceUpdateReq
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.domain.resp.OffboardingChecklistResp
import net.uiam.authz.domain.resp.RoleChangeImpactResp
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.agent.domain.resp.AgentToolDescriptionSuggestionResp
import net.uiam.authz.domain.resp.PermissionDescriptionApplyResp
import net.uiam.authz.domain.resp.PermissionDescriptionSuggestionResp
import net.uiam.authz.domain.resp.PermissionExplainResp
import net.uiam.authz.domain.resp.RoleSummarySuggestionResp
import net.uiam.authz.domain.resp.RoleResp
import net.uiam.authz.domain.resp.MenuResp
import net.uiam.authz.domain.req.MenuSaveReq
import net.uiam.authz.domain.resp.UserResourcesResp
import net.uiam.connector.core.domain.resp.ConnectorListItem
import net.uiam.connector.core.domain.resp.SocialLoginResp
import net.uiam.core.domain.resp.MemberTagSuggestionResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.UserBatchImportResp
import net.uiam.core.domain.resp.UserDetailResp
import net.uiam.dept.domain.resp.OrganizationResp
import net.uiam.server.controller.TenantDiscoveryController
import net.uiam.server.domain.resp.AdminSection
import net.uiam.server.domain.resp.TenantProvisionResp
import java.io.File
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 消费端 wire 快照守卫（uiam-sdk-kotlin 设计 spec §6.1）。
 *
 * 目的：把 spec §4 覆盖面的全部消费端 Resp 契约类的序列化形状钉死在
 * `src/test/resources/contract/wire/<namespace>/<ClassName>.json` 快照 fixtures 里，
 * 作为 Kotlin/TS 两套 SDK 手写镜像的唯一事实源（跨仓防静默漂移）。
 *
 * 机制：
 * - **显式清单驱动**：[CONTRACTS]（namespace → 契约类列表）。嵌套 data class 不单列
 *   （序列化时自然展开）；后续新增消费端契约必须先补清单再写类。
 * - **canonicalInstance**：反射主构造逐参"字段填满"——String→参数名（自述性 fixture）、
 *   Int/Long→1、Boolean→true、List→单元素递归填充、Map→单条目样例、enum→第一个常量、
 *   嵌套 data class→递归；递归深度 ≤ [MAX_DEPTH]，超深的可空参数置 null 防环；
 *   可空字段尽量填非空值（防 NON_NULL 序列化策略把字段名从 fixture 里吞掉）。
 *   注意：非空参数收到 null 会被 Kotlin intrinsic 拒绝（NPE 即清单/填充器缺口信号），
 *   有意不静默。
 * - **mapper 与线上一致**：全局 SNAKE_CASE 命名策略，对齐 `application.yml`
 *   `spring.jackson.property-naming-strategy: SNAKE_CASE`（Spring Boot 4 线上由 Jackson 3
 *   自动配置消费该键）；类上/字段上显式 `@JsonProperty` 自然生效（WebAuthn 组 camelCase
 *   键随之覆盖）。本测试不起 Spring context，手动构建 Jackson 2 mapper——两个 JSON 世代对
 *   本清单契约的键名语义一致；`WRITE_DATES_AS_TIMESTAMPS` 关闭对齐线上默认的 ISO-8601
 *   文本时间。
 * - **双模式**：verify（默认，JsonNode 树比对，键序无关）/ regenerate
 *   （`-Duiam.contract.update=true`，写入文件——Gradle 默认不透传 `-D` 到测试 JVM，
 *   由模块 `build.gradle.kts` 显式转发该系统属性）。
 * - **防假绿**：生成/比对总数 ≥ [MIN_GENERATED] 下限；无清单外多余 fixture。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
class ConsumerWireSnapshotTest {

    // ================================ 显式清单（Step 1 汇总） ================================

    /**
     * spec §4 消费端覆盖面 → 契约类 FQN 清单（namespace 子目录与 uiam-sdk-kotlin 的
     * namespace 命名一致）。已核定 41 个类（见 [MIN_GENERATED] 注释）。
     */
    private val CONTRACTS: Map<String, List<Class<*>>> = mapOf(
        // §4.1 认证核心（AuthController）：login / refresh / switch-tenant → LoginResp；
        // bridge/consume（BridgeController）→ AuthTokenResp；me → CurrentUserResp；
        // available-tenants → AvailableTenantsResp。
        // UserInfo/TenantInfo/SpaceInfo 随 LoginResp 自然展开，不单列。
        "auth" to listOf(
            LoginResp::class.java,
            AuthTokenResp::class.java,
            AuthController.CurrentUserResp::class.java,
            AuthController.AvailableTenantsResp::class.java,
            LoginOptionsResp::class.java,
        ),
        // §4.2 注册（RegisterController）→ RegisterResp
        "register" to listOf(RegisterResp::class.java),
        // §4.3 图形验证码（CaptchaController）→ CaptchaResp
        "captcha" to listOf(CaptchaResp::class.java),
        // §4.4 密码重置（PasswordResetController）→ PasswordResetResp
        "password" to listOf(PasswordResetResp::class.java),
        // §4.5 扫码登录（QrLoginController）→ QrLoginSessionResp（内嵌 AuthTokenResp 自然展开）
        "qrlogin" to listOf(QrLoginSessionResp::class.java),
        // §4.6 WebAuthn/Passkey（WebAuthnController）：混合 wire 命名（类级 SNAKE_CASE 下
        // 逐字段显式 @JsonProperty 锁 camelCase 键）。WebAuthnUserResp 等 3 个嵌套类自然展开。
        "passkey" to listOf(
            WebAuthnRegistrationResp::class.java,
            WebAuthnLoginResp::class.java,
            WebAuthnCredentialResp::class.java,
        ),
        // §4.7 邮件魔法链接（MagicLinkController）
        "magiclink" to listOf(
            MagicLinkRequestResp::class.java,
            MagicLinkVerifyResp::class.java,
        ),
        // §4.8 个人资料与 MFA 自助（ProfileController）。MFA 状态/备份码等端点线上返回
        // 字面 Map（无契约类），不在本快照机制覆盖内。MFA 因子清单（U1 user-app completion
        // Task 2）→ MfaFactorResp。
        "profile" to listOf(
            ProfileResp::class.java,
            TotpSetupResp::class.java,
            MfaFactorResp::class.java,
        ),
        // §4.9 会话管理（SessionManagementController）→ PageResult<UserSessionResp>；
        // 分页信封 PageResult 为 unilibs 泛型包装，不属逐类快照，仅钉元素契约。
        "session" to listOf(UserSessionResp::class.java),
        // §4.10 个人 API Key（PersonalApiKeyController / ApiKeyIntrospectController）→
        // CreateApiKeyResp / ApiKeyItemResp / ApiKeyIntrospectResp（UTIS v1 Task 11 入快照）
        "apikey" to listOf(
            CreateApiKeyResp::class.java,
            ApiKeyItemResp::class.java,
            ApiKeyIntrospectResp::class.java,
        ),
        // §4.11 社交登录（ConnectorController）→ ConnectorListItem / SocialLoginResp
        //（auth-url/bind/unbind/identities 线上返回字面 Map，无契约类）。
        "connector" to listOf(
            ConnectorListItem::class.java,
            SocialLoginResp::class.java,
        ),
        // §4.12 租户/空间上下文（UserContextController）。TenantRef/SpaceRef/IdentityRef
        // 随 UserContextResp 自然展开。
        "context" to listOf(
            UserTenantResp::class.java,
            UserSpaceResp::class.java,
            UserContextResp::class.java,
            SwitchContextResult::class.java,
        ),
        // §4.13 用户门户自助：login-history / applications / overview / app-groups
        // （authn 域）+ resources/permissions（authz 域，MenuResp 随 UserResourcesResp 展开）。
        // applications/{id}/launch → ApplicationLaunchResp（app-protocol-adapter P1 Task 5，
        // 嵌套 PostBindingDto 随字段自然展开；Task 12 注册，替代旧字面 Map 响应）。
        "userportal" to listOf(
            UserLoginHistoryResp::class.java,
            UserApplicationResp::class.java,
            UserOverviewResp::class.java,
            UserAppGroupResp::class.java,
            ApplicationLaunchResp::class.java,
            UserResourcesResp::class.java,
            PermissionResp::class.java,
        ),
        // §4.14 公开发现：tenant-discovery → DiscoveryResponse。
        // PublicSpaceController 线上返回字面 Map，无契约类。
        "discovery" to listOf(
            TenantDiscoveryController.DiscoveryResponse::class.java,
        ),
        // §4.16 企业开通编排（TenantProvisioningController，acme P1）：provision →
        // TenantProvisionResp（TenantSection/SpaceSection/ItemSection/ApplicationSection/
        // ConnectorSection/PermissionSection 随字段自然展开）；bindAdmin → AdminSection
        //（亦为 TenantProvisionResp.admin 字段类型，但作为补绑端点根契约单列）。
        "provision" to listOf(
            TenantProvisionResp::class.java,
            AdminSection::class.java,
        ),
        // §4.17 admin 目录同步面（acme P1，/admv1/...）：organizations → OrganizationResp
        //（OrganizationTypeEnum/statusEnum 自然展开为枚举名文本）；users → UserDetailResp /
        // UserBatchImportResp（嵌套 Item 随字段自然展开）；spaces → SpaceResp
        //（PageResult<SpaceResp> 泛型信封不单独钉，仅钉元素契约，同 session 先例）。
        // §4.18 admin 应用模板面（app-protocol-adapter P1，/admv1/app-templates）：目录 →
        // AppTemplateResp；verify → TemplateVerifyResp（嵌套 TemplateCheck 随字段自然展开）；
        // instantiate → ApplicationSecretResp（一次性密钥响应，client_secret 明文仅此一次）。
        // §permission-description-ai P1（/admv1/spaces/permissions/descriptions/*）：
        // AI 建议与逐条应用结果（嵌套 Item 随字段自然展开）。
        // §permission-explain P2（/admv1/permissions/explain、/admv1/roles/{id}/summarize、
        // /admv1/agent-tools/descriptions/generate）：解释、角色摘要、工具描述建议。
        "admin" to listOf(
            ApplicationResp::class.java,
            OrganizationResp::class.java,
            net.uiam.core.domain.resp.UserResp::class.java,
            UserDetailResp::class.java,
            UserBatchImportResp::class.java,
            SpaceResp::class.java,
            AppTemplateResp::class.java,
            TemplateVerifyResp::class.java,
            ApplicationSecretResp::class.java,
            // S091 RFC 7591：注册令牌签发/管理（/admv1/registration-tokens）
            RegistrationTokenResp::class.java,
            RegistrationTokenSecretResp::class.java,
            PermissionDescriptionSuggestionResp::class.java,
            PermissionDescriptionApplyResp::class.java,
            PermissionExplainResp::class.java,
            RoleSummarySuggestionResp::class.java,
            AgentToolDescriptionSuggestionResp::class.java,
            MemberTagSuggestionResp::class.java,
            AlertInvestigationResp::class.java,
            SecurityDigestResp::class.java,
            RoleChangeImpactResp::class.java,
            AuditNaturalQueryResp::class.java,
            PermissionRecommendationResp::class.java,
            AgentToolCallDigestResp::class.java,
            OffboardingChecklistResp::class.java,
            UserActivityDigestResp::class.java,
            // employee-risk-profiling P16（/admv1/risk-profiles*）：画像/标签/解释/离职信号
            RiskProfileResp::class.java,
            RiskLabelResp::class.java,
            RiskExplanationResp::class.java,
            DepartureSignalResp::class.java,
            // identity-nl-query P17（/admv1/identity/nl-query）：身份域自然语言查询
            IdentityNaturalQueryResp::class.java,
            // permission-usage-analysis S5（/admv1/permission-usage/*）：使用分析页元素 + 汇总
            PermissionUsageAnalysisResp::class.java,
            PermissionUsageSummaryResp::class.java,
            // role-mining S6（/admv1/role-mining/*）：角色权限使用矩阵行 + AI 瘦身分析
            RolePermissionUsageRowResp::class.java,
            RoleSlimmingAnalysisResp::class.java,
            // access-request S7（/v1/user/access-requests + /admv1/access-requests）：访问申请治理留痕
            AccessRequestResp::class.java,
            // multi-model-authz（/admv1/spaces/{uuid}/authz-model、/admv1/abac-policies、
            // /admv1/acl-entries）：空间模型绑定 + ABAC 策略 + ACL 条目
            AuthzModelBindingResp::class.java,
            AuthzModelBindingPreviewResp::class.java,
            AbacPolicyResp::class.java,
            AclEntryResp::class.java,
            // rbac2-sod（/admv1/role-conflicts）：角色互斥约束（SSD/DSD）
            RoleConflictResp::class.java,
            // 多模型调试端点（/admv1/authz/decisions）：判定解释
            AuthorizationDecisionResp::class.java,
            // 权限三件套后台可配置（2026-11-01）：角色 CRUD Resp（dataScope wire 从 int 改
            // 枚举小写串）+ 系统菜单面 /sysv1/menus 的 Resp/Req 契约（首例 Req 入快照——
            // console 菜单表单曾因键名漂移打错键，钉死写侧契约防复发）
            RoleResp::class.java,
            MenuResp::class.java,
            MenuSaveReq::class.java,
            // legacy ERP sidecar bridge（2026-12-06）：身份源管理面 + sidecar 运行面契约
            //（identity-source CRUD/轮换/主权切换/接管 + bridge manifest/sync-batch/
            // resolve-subject/writeback-ack/sync-task/proxy-invoke）
            IdentitySourceCreateReq::class.java,
            IdentitySourceUpdateReq::class.java,
            IdentitySourceResp::class.java,
            IdentitySourceRotateSecretResp::class.java,
            SovereigntyTransitionReq::class.java,
            BridgeClaimReq::class.java,
            BridgeClaimResp::class.java,
            BridgeSyncTaskResp::class.java,
            BridgeManifestResp::class.java,
            BridgeSyncBatchReq::class.java,
            BridgeSyncBatchResp::class.java,
            BridgeSubjectResolveReq::class.java,
            BridgeSubjectResolveResp::class.java,
            BridgeWritebackAckReq::class.java,
            BridgeWritebackAckResp::class.java,
            BridgeSyncTaskCreateReq::class.java,
            BridgeSyncTaskCompleteReq::class.java,
            BridgeProxyInvokeReq::class.java,
            BridgeProxyInvokeResp::class.java,
        ),
        // authn-flow-engine Task 4（spec §6.2/§五）：执行面 flow 会话契约 FlowInstanceResp 族
        // （8 类，嵌套成员按 brief 逐类单列供 SDK 逐类镜像）+ 管理面 FlowResp/StageResp/
        // PolicyResp。Req 契约（FlowInstanceCreateReq/StageExecuteReq/管理面 Req 族）不入
        // 本快照：机制只钉 Resp 形状（与既有清单一致，Req 从无先例）。
        "authn-flow" to listOf(
            net.uiam.authn.flow.domain.resp.FlowInstanceResp::class.java,
            net.uiam.authn.flow.domain.resp.FlowRefResp::class.java,
            net.uiam.authn.flow.domain.resp.FlowTenantRef::class.java,
            net.uiam.authn.flow.domain.resp.StageDescriptor::class.java,
            net.uiam.authn.flow.domain.resp.StagePayload::class.java,
            net.uiam.authn.flow.domain.resp.MethodOptionResp::class.java,
            net.uiam.authn.flow.domain.resp.StageLaunchResp::class.java,
            net.uiam.authn.flow.domain.resp.FlowTokenResultResp::class.java,
            net.uiam.authn.flow.domain.resp.FlowResp::class.java,
            net.uiam.authn.flow.domain.resp.StageResp::class.java,
            net.uiam.authn.flow.domain.resp.PolicyResp::class.java,
        ),
        // Agent-first IAM Phase 1–3 契约快照（数字员工治理 / 2B Outbound Vault / HITL Mandate / RAG / Workload / Sub-Agent / 风险免疫）
        "agent" to listOf(
            net.uiam.agent.domain.resp.AgentResp::class.java,
            net.uiam.agent.domain.resp.AgentInstantiateResp::class.java,
            net.uiam.agent.domain.resp.AgentCredentialResp::class.java,
            net.uiam.agent.domain.resp.AgentTemplateResp::class.java,
            net.uiam.agent.domain.resp.AgentToolResp::class.java,
            net.uiam.agent.outbound.domain.resp.OutboundAuthorizeResp::class.java,
            net.uiam.agent.outbound.domain.resp.OutboundOAuthStartResp::class.java,
            net.uiam.agent.outbound.domain.resp.OutboundGrantResp::class.java,
            net.uiam.agent.outbound.domain.resp.OutboundProviderResp::class.java,
            net.uiam.agent.outbound.domain.resp.OutboundToolAuthzResp::class.java,
            net.uiam.agent.approval.domain.AgentActionApprovalResp::class.java,
            net.uiam.agent.approval.domain.AgentActionApprovalApproveResp::class.java,
            net.uiam.authz.domain.rag.RagSearchFilterResp::class.java,
            net.uiam.authz.domain.rag.RagFilterDocumentsResp::class.java,
            net.uiam.agent.controller.federation.WorkloadTokenExchangeResp::class.java,
            net.uiam.agent.subagent.EphemeralSubTokenResp::class.java,
            net.uiam.agent.subagent.EphemeralSubTokenIntrospectResp::class.java,
            net.uiam.agent.immunity.AgentRiskInterventionResp::class.java,
            net.uiam.agent.immunity.AgentLeastPrivilegeResp::class.java,
            // 统一 Programmatic PDP（POST /v1/authz/decisions）：UTIS v1 各档工具 PEP 的 M2M 代查契约
            net.uiam.agent.decision.ProgrammaticDecisionReq::class.java,
            net.uiam.agent.decision.ProgrammaticDecisionResp::class.java,
            // UTIS v1 工具提供方（2026-12-08）：管理面 CRUD/凭据轮换 + 清单申报/同步 +
            // 运行面发现 + 数据范围组织成员解析（内嵌 ManifestPermission/ManifestTool/
            // ToolProviderPepCredentials/ToolProviderDiscoverItem 随字段自然展开）
            net.uiam.agent.toolprovider.domain.req.ToolProviderCreateReq::class.java,
            net.uiam.agent.toolprovider.domain.req.ToolProviderUpdateReq::class.java,
            net.uiam.agent.toolprovider.domain.req.ToolProviderManifestReq::class.java,
            net.uiam.agent.toolprovider.domain.req.OrgMembersResolveReq::class.java,
            net.uiam.agent.toolprovider.domain.resp.ToolProviderResp::class.java,
            net.uiam.agent.toolprovider.domain.resp.ToolProviderRotateSecretResp::class.java,
            net.uiam.agent.toolprovider.domain.resp.ToolProviderToolResp::class.java,
            net.uiam.agent.toolprovider.domain.resp.ToolProviderManifestSyncResp::class.java,
            net.uiam.agent.toolprovider.domain.resp.ToolProviderDiscoverResp::class.java,
            net.uiam.agent.toolprovider.domain.resp.OrgMembersResolveResp::class.java,
        ),
        // §4.15 OIDC（uiam-protocol-oidc）：discovery/token/userinfo/introspect/jwks 在服务端
        // 均为 Spring Authorization Server 标准端点或字面 Map（无 uiam DTO 类），本快照机制
        // 无法逐类钉住；其 wire 形状由 OIDC 规范 + SDK 侧单测守护，见 task-19 报告记录。
    )

    // ================================ 模式与常量 ================================

    /** regenerate 开关：`-Duiam.contract.update=true`（由 build.gradle.kts 转发进测试 JVM）。 */
    private val updateMode: Boolean = System.getProperty("uiam.contract.update") == "true"

    /** fixtures 根目录（Gradle 测试 JVM 工作目录 = 本模块目录 uiam-server/uiam-server）。 */
    private val fixturesRoot = File("src/test/resources/contract/wire")

    /**
     * 生成/比对总数下限（防假绿）。按清单核定 = 76（S091 DCR：admin 补 RegistrationTokenResp/SecretResp 2）：
     * auth 5（U1 login-options +1）+ register 1 + captcha 1 + password 1 + qrlogin 1 +
     * passkey 3 + magiclink 2 + profile 3（U1 mfa-factors +1）+ session 1 + apikey 2 +
     * connector 2 + context 4 + userportal 7 + discovery 1 + provision 2 + admin 14
     * （task-21 目录同步 4 + task-9 app-templates 3 + U1 ApplicationResp + P1 描述 AI 2 + P3 标签建议 1
     * + P8 审计 NL 查询 1 + P9 权限推荐 1 + P10 Agent 工具调用解读 1 + P13 离职交接检查单 1 + P14 用户行为基线解读 1
     * + P16 风险画像 4：RiskProfileResp/RiskLabelResp/RiskExplanationResp/DepartureSignalResp
     * + P17 身份域自然语言查询 1 + S5 权限使用分析 2：PermissionUsageAnalysisResp/PermissionUsageSummaryResp
     * + S6 角色挖掘 2：RolePermissionUsageRowResp/RoleSlimmingAnalysisResp
     * + S7 访问申请 1：AccessRequestResp）+ 权限三件套 3：RoleResp/MenuResp(admin)/MenuSaveReq。
     * （brief 初估 40+ 未达：OIDC 组、字面 Map 端点与 PageResult 信封均无服务端 DTO 类，
     * 见类注释与 task-19 报告。）新契约入清单后须同步上调此值。
     * authn-flow-engine Task 4（2026-09-19）：authn-flow 命名空间 +11（执行面 8：
     * FlowInstanceResp/FlowRefResp/FlowTenantRef/StageDescriptor/StagePayload/
     * MethodOptionResp/StageLaunchResp/FlowTokenResultResp + 管理面 3：
     * FlowResp/StageResp/PolicyResp）→ 85。合并 authn-flow-engine 后实际
     * fixture 总数 90（main 79 + flow 11）。
     * legacy ERP sidecar bridge（2026-12-06）：admin +19（身份源 4：CreateReq/UpdateReq/
     * Resp/RotateSecretResp + 主权切换 1 + bridge 14：claim 2 / sync-task Resp/Create/
     * Complete 3 / manifest 1 / sync-batch 2 / resolve-subject 2 / writeback-ack 2 /
     * proxy-invoke 2）→ 129；统一 Programmatic PDP Req/Resp 2 → 131。
     * UTIS v1 工具提供方（2026-12-08）：agent +9（ToolProviderCreateReq/UpdateReq/
     * ManifestReq + OrgMembersResolveReq + ToolProviderResp/RotateSecretResp/
     * ManifestSyncResp/DiscoverResp + OrgMembersResolveResp）→ 140；
     * Task 11：apikey +1（ApiKeyIntrospectResp，追加 identity_uuid / status）→ 141；
     * 逐工具治理控制面：agent +1（ToolProviderToolResp）→ 142。
     */
    private val MIN_GENERATED = 142

    /** 递归深度上限：超深的可空参数置 null 防环（如 PermissionResp.children）。 */
    private val MAX_DEPTH = 3

    /**
     * 与线上一致的 mapper：**Jackson 3（tools.jackson）+ KotlinModule**——Spring Boot 4
     * 的 HTTP 序列化器是 Jackson 3 且自动注册 Kotlin 模块（布尔 isXxx 属性名以 Kotlin
     * 声明为准，如 `is_current` 而非 `current`）。用 Jackson 2 的 ObjectMapper 生成快照
     * 会让 JsonNode 等绑定类型漏检漂移（2026-09-09 实录：AppTemplateResp.configSchema
     * 挂 Jackson 2 节点，fixtures 全绿但线上输出 isXxx() 元属性垃圾）。
     * 全局 SNAKE_CASE 对齐 application.yml `spring.jackson.property-naming-strategy`；
     * Jackson 3 日期默认即 ISO-8601 文本、java.time 内建，无需额外开关。
     */
    private val mapper = JsonMapper.builder()
        .addModule(KotlinModule.Builder().build())
        .propertyNamingStrategy(PropertyNamingStrategies.SNAKE_CASE)
        .build()

    // ================================ 测试体 ================================

    @Test
    fun `consumer resp wire shapes match committed snapshot fixtures`() {
        // ---- 清单驱动：逐类生成规范实例并序列化 ----
        val manifestEntries = CONTRACTS
            .flatMap { (namespace, classes) -> classes.map { namespace to it } }
            .sortedBy { "${it.first}/${it.second.simpleName}" }
        assertTrue(
            manifestEntries.size >= MIN_GENERATED,
            "清单条目过少（${manifestEntries.size} < $MIN_GENERATED），清单可能被误删——防假绿断言",
        )

        val actualTrees = linkedMapOf<Pair<String, String>, String>()
        for ((namespace, clazz) in manifestEntries) {
            val canonical = canonicalInstance(clazz, depth = 0)
            actualTrees[namespace to clazz.simpleName] =
                mapper.writerWithDefaultPrettyPrinter().writeValueAsString(canonical)
        }
        assertEquals(
            MIN_GENERATED,
            actualTrees.size,
            "生成/比对总数应等于清单条目数（防反射构造静默失败）",
        )

        if (updateMode) {
            actualTrees.forEach { (key, json) ->
                val file = fixtureFile(key.first, key.second)
                file.parentFile.mkdirs()
                file.writeText(json + "\n")
            }
            println("ConsumerWireSnapshotTest: regenerated ${actualTrees.size} fixtures under $fixturesRoot")
        }

        // ---- 无清单外多余 fixture（两种模式都检查，防止废弃快照静默滞留）----
        val manifestNames = actualTrees.keys.toSet()
        assertTrue(fixturesRoot.isDirectory, "fixtures 目录不存在: ${fixturesRoot.absolutePath}")
        val onDisk = fixturesRoot.walkTopDown()
            .filter { it.isFile && it.extension == "json" }
            .map { it.parentFile.name to it.nameWithoutExtension }
            .toSet()
        val extras = onDisk - manifestNames
        assertTrue(
            extras.isEmpty(),
            "发现清单外多余 fixture（清单收错类或类已删除未清产物）：\n" +
                extras.sortedBy { "${it.first}/${it.second}" }.joinToString("\n") { "${it.first}/${it.second}.json" },
        )

        // ---- verify：JsonNode 树比对（键序无关）----
        if (!updateMode) {
            actualTrees.forEach { (key, actualJson) ->
                val file = fixtureFile(key.first, key.second)
                assertTrue(file.isFile, "fixture 缺失：${file.path}——请 regenerate（-Duiam.contract.update=true）并人工过目")
                val expected = mapper.readTree(file.readText())
                val actual = mapper.readTree(actualJson)
                assertEquals(
                    expected,
                    actual,
                    "wire 快照不匹配：${key.first}/${key.second}.json。\n" +
                        "若为有意的契约变更：重新生成 fixtures（diff 入 PR）并同步两个 SDK 镜像" +
                        "（uiam-sdk-kotlin + TS SDK）；若键名意外漂移，先核对显式 @JsonProperty。",
                )
            }
        }
    }

    // ================================ 规范实例生成 ================================

    /** 反射主构造（非 synthetic 且参数最多的构造器，即 data class primary constructor）逐参填满。 */
    private fun canonicalInstance(clazz: Class<*>, depth: Int): Any {
        val constructor = clazz.declaredConstructors
            .filter { it.parameterCount > 0 && !it.isSynthetic }
            .maxByOrNull { it.parameterCount }
            ?: error("契约类缺少带参主构造，无法生成规范实例: ${clazz.name}")
        constructor.isAccessible = true
        val args = constructor.parameters
            .map { fillValue(it.type, it.parameterizedType, it.name, depth) }
            .toTypedArray()
        return constructor.newInstance(*args)
    }

    private fun fillValue(type: Class<*>, genericType: java.lang.reflect.Type, name: String?, depth: Int): Any? {
        return when {
            type == String::class.java -> name ?: "sample"
            // 可空 Int/Long/Boolean 编译为装箱类型（Integer/Long/Boolean），非空为原生
            // primitive——两种都要认（UuidOnlyRespContractTest.isLongType 同款规则）
            type == Int::class.java || type == Int::class.javaObjectType || type == Integer.TYPE -> 1
            type == Long::class.java || type == Long::class.javaObjectType || type == java.lang.Long.TYPE -> 1L
            type == Boolean::class.java || type == Boolean::class.javaObjectType || type == java.lang.Boolean.TYPE -> true
            type == Double::class.java || type == Double::class.javaObjectType || type == java.lang.Double.TYPE -> 1.0
            type.isEnum -> type.enumConstants.first()
            type == OffsetDateTime::class.java -> OffsetDateTime.of(2026, 1, 1, 0, 0, 0, 0, ZoneOffset.UTC)
            type == LocalDateTime::class.java -> LocalDateTime.of(2026, 1, 1, 0, 0, 0)
            type == java.time.LocalDate::class.java -> java.time.LocalDate.of(2026, 1, 1)
            // Map → 单条目样例（键名不受命名策略改写，线上即字面键）。字面值无递归、
            // 无环风险，先于深度封顶判定：authn-flow Task 4 的 StageLaunchResp.params
            // （Map<String,String> 非空）位于 FlowInstanceResp→StageDescriptor→
            // StagePayload→StageLaunchResp 链深度 3，封顶置 null 会 NPE。
            // 值按声明值类型填充（Jackson 3 序列化按泛型校验值类型：
            // BridgeSyncTaskResp.stats 的 Map<String, Map<String, Int>> 内层须是 Map）；
            // 值类型未知（Object/Any?）或嵌套过深回落 "sample_value" 字符串。
            Map::class.java.isAssignableFrom(type) -> {
                val valueType = mapValueTypeOf(genericType)
                val valueRaw = valueType?.let { resolveRawClass(it) }
                val value: Any = if (valueRaw != null && valueRaw != Any::class.java && depth < MAX_DEPTH) {
                    fillValue(valueRaw, valueType, "sample_value", depth + 1)!!
                } else {
                    "sample_value"
                }
                mapOf("sample_key" to value)
            }
            // authn-flow-engine Task 14：FlowInstanceResp 作为跨端点回填字段挂在既有 Resp
            // 上（AuthTokenResp.flow / SocialLoginResp.flow / QrLoginSessionResp.flow /
            // WebAuthnLoginResp.flow），嵌套链深会顶到 MAX_DEPTH 封顶处的非空 List 参数
            // （StagePayload.methodOptions）上 NPE；且其完整 canonical 形状已由 authn-flow
            // 命名空间钉死，此处嵌套出现时填默认实例（键结构完整可见，零连带 diff）。
            type == net.uiam.authn.flow.domain.resp.FlowInstanceResp::class.java ->
                net.uiam.authn.flow.domain.resp.FlowInstanceResp()
            // 以下复合类型受深度封顶（深度按 data class 实例嵌套层数计）；超深的可空参数
            // 置 null 防环（如 PermissionResp.children），非空参数会 NPE 暴露清单缺口
            depth >= MAX_DEPTH -> null
            // List / MutableList（Kotlin 二者编译为 java.util.List）→ 单元素递归填充。
            // 元素类型可能是通配符（如 BridgeSyncBatchReq.items: List<Map<String, Any?>>
            // 编译为 List<? extends Map<String, ?>>），取上界 raw type 再递归。
            List::class.java.isAssignableFrom(type) -> {
                val elementType = resolveListElementType(genericType)
                    ?: error("无法解析 List 元素类型: $name @ $genericType")
                listOf(fillValue(elementType, elementType, name, depth))
            }
            // 嵌套 data class / 其他可构造契约类型 → 递归
            isContractDataClass(type) -> canonicalInstance(type, depth + 1)
            // 未知类型：可空参数置 null（NON_NULL 下会吞键，人工过目时可见）；非空参数会
            // 被 Kotlin intrinsic 拒绝并 NPE——有意的响亮失败，提示扩展本填充器。
            else -> null
        }
    }

    private fun isContractDataClass(type: Class<*>): Boolean =
        type.name.startsWith("net.uiam.") &&
            !type.isEnum && !type.isInterface &&
            type.declaredConstructors.any { it.parameterCount > 0 }

    /**
     * 解析 List 元素类型：取列表类型的第一个实参，再解析该实参的 raw class
     * （裸 Class / ParameterizedType 的 raw type / 通配符上界的 raw type，
     * 如 `List<Map<String, Any?>>` 编译出的 `? extends Map<String, ?>` → Map）。
     */
    private fun resolveListElementType(listType: java.lang.reflect.Type): Class<*>? {
        val element = when (val t = listType) {
            is java.lang.reflect.ParameterizedType -> t.actualTypeArguments.firstOrNull() ?: return null
            is Class<*> -> t
            else -> return null
        }
        return resolveRawClass(element)
    }

    private fun resolveRawClass(type: java.lang.reflect.Type): Class<*>? = when (val t = type) {
        is Class<*> -> t
        is java.lang.reflect.ParameterizedType -> t.rawType as? Class<*>
        is java.lang.reflect.WildcardType -> t.upperBounds.firstNotNullOfOrNull { resolveRawClass(it) }
        else -> null
    }

    /** 解析 Map 值类型的完整 Type（Kotlin 泛型编译成通配符，如 `? extends Map<...>`，逐层解包）。 */
    private fun mapValueTypeOf(mapType: java.lang.reflect.Type): java.lang.reflect.Type? = when (val t = mapType) {
        is java.lang.reflect.ParameterizedType -> t.actualTypeArguments.getOrNull(1)
        is java.lang.reflect.WildcardType -> t.upperBounds.firstNotNullOfOrNull { mapValueTypeOf(it) }
        else -> null
    }

    private fun fixtureFile(namespace: String, simpleName: String): File =
        fixturesRoot.resolve(namespace).resolve("$simpleName.json")
}
