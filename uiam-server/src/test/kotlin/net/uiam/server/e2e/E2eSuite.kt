package net.uiam.server.e2e

import org.junit.jupiter.api.BeforeAll
import org.junit.jupiter.api.MethodOrderer
import org.junit.jupiter.api.Nested
import org.junit.jupiter.api.Order
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.TestInstance
import org.junit.jupiter.api.TestMethodOrder
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.boot.test.context.SpringBootTest
import org.springframework.context.annotation.Import
import org.springframework.test.context.ActiveProfiles
import org.springframework.test.context.DynamicPropertyRegistry
import org.springframework.test.context.DynamicPropertySource
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.api.ConnectorType
import net.uiam.core.service.security.SecretEncryptionService
import net.uiam.server.e2e.bootstrap.E2eBootstrap
import net.uiam.server.e2e.scenarios.BridgeSidecarScenario
import net.uiam.server.e2e.scenarios.ScimProvisioningScenario
import net.uiam.server.e2e.scenarios.ErrorContractScenario
import net.uiam.server.e2e.scenarios.LoginScenario
import net.uiam.server.e2e.scenarios.M2mRbacScenario
import net.uiam.server.e2e.scenarios.MfaScenario
import net.uiam.server.e2e.scenarios.OidcAuthCodeScenario
import net.uiam.server.e2e.scenarios.SocialLoginScenario
import net.uiam.server.e2e.scenarios.TenantIsolationScenario
import net.uiam.server.e2e.support.E2eHttpClient
import net.uiam.server.e2e.support.E2eJson
import net.uiam.server.e2e.support.E2eJwt
import net.uiam.server.e2e.support.E2eRbacProbeController
import net.uiam.server.e2e.support.StubConnectorProviderConfig
import net.uiam.server.e2e.support.StubGoogleProvider
import net.uiam.server.e2e.support.json
import net.uiam.server.e2e.support.text
import tools.jackson.databind.ObjectMapper
import java.net.ServerSocket
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs

/**
 * UIAM 真实场景 E2E 自动化测试套件入口（spec D1/D6/D13/D14）。
 *
 * 仅在设置 `UIAM_E2E_JDBC_URL` 时启用；常规 `./gradlew test` 整体跳过。
 * 推荐入口：`scripts/run-e2e.sh [pg|mysql|both]`。
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.DEFINED_PORT)
@ActiveProfiles("dev")
@EnabledIfEnvironmentVariable(named = "UIAM_E2E_JDBC_URL", matches = ".+")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
@Import(StubConnectorProviderConfig::class, E2eRbacProbeController::class)
class E2eSuite {

    companion object {
        // spec D14：uiam.oauth2.issuer-url 在 bean 创建期即绑定，需启动前自选空闲端口
        // S12 隧道握手负例：JDK HttpClient 默认禁止发送受限头（Connection/Upgrade），
        // 测试 JVM 内放宽以构造真正的 WS 升级请求（必须在首个 java.net.http.HttpClient
        // 构建前生效，故置于套件类加载期）
        init {
            System.setProperty("jdk.httpclient.allowRestrictedHeaders", "Connection,Upgrade,Host")
        }

        val port: Int = ServerSocket(0).use { it.localPort }
        val baseUrl: String = "http://localhost:$port"

        @JvmStatic
        @DynamicPropertySource
        fun e2eProperties(reg: DynamicPropertyRegistry) = E2eEnv.register(reg, port)
    }

    @Autowired
    lateinit var objectMapper: ObjectMapper

    @Autowired
    lateinit var secretEncryptionService: SecretEncryptionService

    @Autowired
    lateinit var connectorProviders: List<ConnectorProvider>

    lateinit var http: E2eHttpClient
    lateinit var json: E2eJson
    lateinit var jwt: E2eJwt

    // 每 JVM 仅惰性引导一次（spec D13）
    val boot: E2eBootstrap by lazy { E2eBootstrap(http, json).run() }

    // S5 场景状态（tok/totpSecret）必须活过 @Order(1..4) 四个用例；@Nested inner class
    // 默认 per-method 生命周期会把放在组内的 lazy 属性重置，故持有在外层类（pre-flight 裁决）
    private val mfaScenario by lazy { MfaScenario(http, json, jwt, boot, secretEncryptionService) }

    // S6 场景持有在外层类，使 ensureConnector()（by lazy）每 JVM 最多执行一次
    private val socialLoginScenario by lazy { SocialLoginScenario(http, json, jwt, boot) }

    // S12 场景状态（sidecar 凭据/长连接隧道/主权阶段）必须活过 @Order(1..14) 十四个用例，
    // 同 S5 裁决持有在外层类（@Nested inner class 默认 per-method 生命周期会重置组内属性）
    private val bridgeScenario by lazy { BridgeSidecarScenario(http, json, objectMapper, boot) }

    @BeforeAll
    fun initSupport() {
        http = E2eHttpClient(baseUrl, objectMapper)
        json = E2eJson(objectMapper)
        jwt = E2eJwt(objectMapper)
    }

    @Test
    fun `context boots against fresh database and serves oidc discovery`() {
        val discovery = http.get("/.well-known/openid-configuration")
        assertEquals(200, discovery.status)
        assertEquals(E2eSuite.baseUrl, discovery.json(json).text("issuer"))
        assertEquals("${E2eSuite.baseUrl}/oidc/jwks", discovery.json(json).text("jwks_uri"))
        val status = http.get("/sysv1/system/status")
        assertEquals(200, status.status)
        assertFalse(status.json(json).text("initialized").toBoolean(), "E2E 需要空库，请用 scripts/run-e2e.sh 运行")
    }

    @Test
    fun `stub google provider overrides real google provider`() {
        val googleProviders = connectorProviders.filter { it.type == ConnectorType.GOOGLE }
        assertEquals(1, googleProviders.size, "StubGoogleProvider 应按 bean 名覆写真实 GoogleProvider，List<ConnectorProvider> 中仅存在 1 个 GOOGLE provider")
        assertIs<StubGoogleProvider>(googleProviders.single())
    }

    @Nested
    inner class S1Login {
        private val s by lazy { LoginScenario(http, json, jwt, boot) }

        @Test
        fun `password login completes with JWT and me endpoint agrees`() = s.passwordLoginCompletesWithJwt()

        @Test
        fun `wrong password is rejected without token`() = s.wrongPasswordIsRejectedWithoutToken()

        @Test
        fun `wrong password on dedicated identity leaves alice usable`() = s.wrongPasswordOnDedicatedIdentityLeavesAliceUsable()

        @Test
        fun `password grant issues token and rejects bad secret`() = s.passwordGrantIssuesTokenAndRejectsBadSecret()
    }

    @Nested
    inner class S2OidcAuthCode {
        private val s by lazy { OidcAuthCodeScenario(http, json, jwt, boot) }

        @Test
        fun `authorization code with PKCE issues id token signed by JWKS`() = s.authorizationCodeWithPkceIssuesIdTokenSignedByJwks()

        @Test
        fun `wrong code verifier is rejected`() = s.wrongCodeVerifierIsRejected()

        @Test
        fun `authorize without PKCE is rejected for public client`() = s.authorizeWithoutPkceIsRejectedForPublicClient()

        @Test
        fun `authorize without consent is rejected and consent deny redirects`() =
            s.authorizeWithoutConsentIsRejectedAndConsentDenyRedirects()
    }

    @Nested
    inner class S3M2mRbac {
        private val s by lazy { M2mRbacScenario(http, json, jwt, boot) }

        @Test
        fun `client credentials token carries machine claims`() = s.clientCredentialsTokenCarriesMachineClaims()

        @Test
        fun `protected endpoint is denied until role is assigned`() = s.protectedEndpointDeniedUntilRoleAssigned()
    }

    @Nested
    inner class S4TenantIsolation {
        private val s by lazy { TenantIsolationScenario(http, json, jwt, boot) }

        @Test
        fun `cross tenant space header is rejected`() = s.crossTenantSpaceHeaderIsRejected()

        @Test
        fun `cross tenant uuid tenant header is rejected`() = s.crossTenantUuidTenantHeaderIsRejected()

        @Test
        fun `tenant listing excludes other tenant users`() = s.tenantListingExcludesOtherTenantUsers()

        @Test
        fun `other tenant resource is not found`() = s.otherTenantResourceIsNotFound()

        @Test
        fun `missing token is unauthorized`() = s.missingTokenIsUnauthorized()

        @Test
        fun `space admin cannot list tenant wide users`() = s.spaceAdminCannotListTenantUsers()

        @Test
        fun `tenant admin reads own organization and other tenant organization is not found`() =
            s.tenantAdminReadsOwnOrganizationAndOtherTenantOrganizationIsNotFound()
    }

    @Nested
    @TestMethodOrder(MethodOrderer.OrderAnnotation::class)
    inner class S5Mfa {

        @Test
        @Order(1)
        fun `totp enrollment then login requires MFA`() = mfaScenario.totpEnrollmentThenLoginRequiresMfa()

        @Test
        @Order(2)
        fun `wrong MFA code is rejected`() = mfaScenario.wrongMfaCodeIsRejected()

        @Test
        @Order(3)
        fun `backup code works once and reuse is rejected`() = mfaScenario.backupCodeWorksOnceAndReuseIsRejected()

        @Test
        @Order(4)
        fun `sms code passes MFA`() = mfaScenario.smsCodePassesMfa()
    }

    /**
     * S6 社交登录场景（stub IdP：JIT 与预绑定、bridge 票据一次性、自助绑定的所有权边界）。
     *
     * 范围声明（spec S6-6）：社交链路验证到 connector 协议编排 + 身份落库 + token 签发为止，不含与 Google 真实网络的互通。
     */
    @Nested
    inner class S6SocialLogin {

        @Test
        fun `JIT provisioning creates membership and issues token via bridge`() =
            socialLoginScenario.jitProvisioningCreatesMembershipAndIssuesTokenViaBridge()

        @Test
        fun `pre-bound external id logs into the same account`() =
            socialLoginScenario.preBoundExternalIdLogsIntoSameAccount()

        @Test
        fun `mismatched state is rejected`() =
            socialLoginScenario.mismatchedStateIsRejected()

        @Test
        fun `social bind endpoints reject anonymous and foreign identity`() =
            socialLoginScenario.socialBindEndpointsRejectAnonymousAndForeignIdentity()

        @Test
        fun `user manages own social bindings`() =
            socialLoginScenario.userManagesOwnSocialBindings()

        @Test
        fun `batch bind keeps successful items when one fails`() =
            socialLoginScenario.batchBindKeepsSuccessfulItemsWhenOneFails()
    }

    /**
     * S7 错误契约场景：安全链拒绝、JWT / API Key 无效、租户识别不到、无状态授权与个人端点错误，
     * 以及服务层与管理端边界的业务失败（非法筛选值、权限删除后的角色权限列表、
     * 未实现能力、网关配置生成），全部走统一错误出口（problem+json）。详见 ErrorContractScenario。
     */
    @Nested
    inner class S7ErrorContract {
        private val s by lazy { ErrorContractScenario(http, json, boot) }

        @Test
        fun `anonymous request is 401 unauthorized problem json`() = s.anonymousRequestIsUnauthorizedProblem()

        @Test
        fun `undecodable token is 401 token_invalid problem json`() = s.undecodableTokenIsTokenInvalidProblem()

        @Test
        fun `unknown api key is 401 credential_invalid problem json`() = s.unknownApiKeyIsCredentialInvalidProblem()

        @Test
        fun `member without admin role is 403 forbidden problem json`() = s.memberWithoutAdminRoleIsForbiddenProblem()

        @Test
        fun `unresolvable tenant is 400 invalid_parameter problem json`() = s.unresolvableTenantIsInvalidParameterProblem()

        @Test
        fun `stateless authorize endpoints reject bad token and invalid client as problem json`() =
            s.statelessAuthorizeEndpointsRejectBadTokenAndInvalidClientAsProblem()

        @Test
        fun `unknown space status filter is 400 invalid_parameter problem json`() =
            s.unknownSpaceStatusIsInvalidParameterProblem()

        @Test
        fun `deleting a permission attached to a role keeps the role permission listing working`() =
            s.deletingPermissionAttachedToRoleKeepsRolePermissionListing()

        @Test
        fun `unimplemented organization move is 501 not_implemented problem json`() =
            s.unimplementedOrganizationMoveIsNotImplementedProblem()

        @Test
        fun `gateway config generation errors are problem json`() = s.gatewayConfigGenerationErrorsAreProblemJson()
    }

    /**
     * S12 legacy ERP sidecar bridge 端到端场景（Task 12 + HR 一次性密码见证 S4）：
     * 管理面供给/轮换/主权/接管 + 运行面 manifest/同步/回执/代理 + 真实 WebSocket 隧道 +
     * 透传正向见证（erp_master 窗口）+ uiam_master 停回源验密 + HR 一次性密码改密流 + 回写发件箱。
     * 十四个用例强顺序依赖（@Order(1..14)），场景状态见 [bridgeScenario]。
     */
    @Nested
    @TestMethodOrder(MethodOrderer.OrderAnnotation::class)
    inner class S12BridgeSidecar {

        @Test
        @Order(1)
        fun `admin creates an erp_sidecar source and receives one-time credentials`() =
            bridgeScenario.adminCreatesSidecarSourceAndReceivesOneTimeCredentials()

        @Test
        @Order(2)
        fun `rotating the sidecar secret keeps the old secret valid during the grace window`() =
            bridgeScenario.rotatingSidecarSecretKeepsOldSecretValidDuringGraceWindow()

        @Test
        @Order(3)
        fun `a sidecar token of another tenant is rejected on the runtime face`() =
            bridgeScenario.sidecarTokenOfAnotherTenantIsRejectedOnRuntimeFace()

        @Test
        @Order(4)
        fun `tunnel handshake is bound to the source credential`() =
            bridgeScenario.tunnelHandshakeIsBoundToSourceCredential()

        @Test
        @Order(5)
        fun `out-of-order org tree leaders users and roles sync idempotently`() =
            bridgeScenario.outOfOrderOrgTreeLeadersUsersAndRolesSyncIdempotently()

        @Test
        @Order(6)
        fun `erp_master locks synced entities and keeps native role overlays`() =
            bridgeScenario.erpMasterLocksSyncedEntitiesAndKeepsNativeRoleOverlays()

        @Test
        @Order(7)
        fun `a disabled employee loses access immediately`() =
            bridgeScenario.disabledEmployeeLosesAccessImmediately()

        @Test
        @Order(8)
        fun `legacy password verifies through the tunnel and migrates to bcrypt`() =
            bridgeScenario.legacyPasswordVerifiesThroughTunnelAndMigratesToBcrypt()

        @Test
        @Order(9)
        fun `hybrid claim stops inbound overwrite`() =
            bridgeScenario.hybridClaimStopsInboundOverwrite()

        @Test
        @Order(10)
        fun `uiam_master closes inbound sync and writes back exactly once`() =
            bridgeScenario.uiamMasterClosesInboundSyncAndWritesBackExactlyOnce()

        @Test
        @Order(11)
        fun `uiam_master stops source-side verification and never returns 503`() =
            bridgeScenario.uiamMasterStopsSourceSideVerificationAndNeverReturns503()

        @Test
        @Order(12)
        fun `hr issues a one-time password and the forced change completes the first login`() =
            bridgeScenario.hrIssuesOneTimePasswordAndForcedChangeCompletesFirstLogin()

        @Test
        @Order(13)
        fun `cloud proxy-invoke passes the pdp and relays through the tunnel`() =
            bridgeScenario.cloudProxyInvokePassesPdpAndRelaysThroughTunnel()

        @Test
        @Order(14)
        fun `require approval effect persists on abac policy and acl entry`() =
            bridgeScenario.requireApprovalEffectPersistsOnAbacPolicyAndAclEntry()
    }

    @Nested
    inner class S13ScimProvisioning {
        @Test
        fun `scim manages only its own provisioned users and groups`() =
            ScimProvisioningScenario(http, json, boot).provisionsWithinSourceAndDeactivatesUsers()
    }
}
