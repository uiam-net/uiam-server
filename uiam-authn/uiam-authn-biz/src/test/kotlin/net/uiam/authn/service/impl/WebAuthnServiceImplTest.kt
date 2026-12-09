package net.uiam.authn.service.impl

import com.webauthn4j.converter.AttestedCredentialDataConverter
import com.webauthn4j.converter.AttestationObjectConverter
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.data.attestation.AttestationObject
import com.webauthn4j.data.attestation.authenticator.AAGUID
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.atLeastOnce
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.entity.WebAuthnChallengeEntity
import net.uiam.authn.domain.entity.WebAuthnCredentialEntity
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.req.WebAuthnLoginReq
import net.uiam.authn.domain.req.WebAuthnRegistrationReq
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.repository.SecurityRepository
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.util.WebAuthnCodecs
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.time.OffsetDateTime

/**
 * WebAuthn/Passkey 单元测试（task-5 登录签发管道 + task-10 密码学验证闭环）。
 *
 * 覆盖（task-10 brief Step 1 断言清单）：
 * - finishLogin 成功 → resp.token 非 blank（真实 EC2 P-256 断言签名通过验签），
 *   且按 T1 管道签发：clientId="{tenantCode}-login-client"、extraClaims 携带 identity_uuid、
 *   PASSKEY 审计、signCount 单调推进；
 * - 篡改签名拒 / 挑战不匹配拒 / origin 不匹配拒 / signCount 回退拒 / 挑战重放拒 /
 *   无公钥历史凭证 fail-closed；
 * - finishRegistration 成功 → 真实 credentialId + COSE 公钥材料落库；无效挑战拒；
 * - assertion options：rpId 与请求 host 非可注册域后缀关系 → 业务异常；host == rpId
 *   或 host 为 rpId 子域 → 放行。
 *
 * 密码学样例在测试内构造（软件认证器）：ES256（P-256）keypair 生成真实签名，
 * signature = ECDSA(SHA256withECDSA) over authenticatorData || SHA256(clientDataJSON)，
 * 与 webauthn4j AssertionSignatureVerifier 的验签输入一致。
 *
 * 断言边界说明：跟随模块既有登录测试风格（纯 Mockito 单测，无 Spring 上下文/DB）。
 */
class WebAuthnServiceImplTest {

    private val tenantId = 202L
    private val spaceId = 300L
    private val membershipId = 101L
    private val identityId = 55L
    private val identityUuid = "0198c0de-0000-7000-8000-000000000500"
    private val membershipUuid = "0198c0de-0000-7000-8000-000000000501"

    private val securityStore: SecurityRepository = mock(SecurityRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val tokenService: ITokenService = mock(ITokenService::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val identityRepository: IdentityRepository = mock(IdentityRepository::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val flowBackfill: net.uiam.authn.service.IFlowBackfillService =
        mock(net.uiam.authn.service.IFlowBackfillService::class.java)

    private val service = WebAuthnServiceImpl(
        securityStore = securityStore,
        membershipRepository = membershipRepository,
        spaceService = spaceService,
        tokenService = tokenService,
        tenantRepository = tenantRepository,
        identityRepository = identityRepository,
        loginAttemptService = loginAttemptService,
    )

    /** 软件认证器：真实 ES256 keypair + 真实签名，走与真机一致的 WebAuthn 结构 */
    private class SoftwareAuthenticator(val rpId: String) {
        val origin = "https://$rpId"
        private val objectConverter = ObjectConverter()
        private val keyPair: KeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        private val secureRandom = SecureRandom()
        val credentialIdBytes: ByteArray = ByteArray(32).also { secureRandom.nextBytes(it) }

        /** 注册时应落库的公钥材料（attestedCredentialData 序列化，与生产存储格式一致） */
        val attestedCredentialData = AttestedCredentialData(
            AAGUID.ZERO,
            credentialIdBytes,
            EC2COSEKey.create(keyPair.public as ECPublicKey, COSEAlgorithmIdentifier.ES256)
        )
        val publicKeyMaterial: String =
            WebAuthnCodecs.base64UrlEncode(AttestedCredentialDataConverter(objectConverter).convert(attestedCredentialData))

        fun clientDataJsonBytes(type: String, challenge: String): ByteArray =
            """{"type":"$type","challenge":"$challenge","origin":"$origin"}""".toByteArray(StandardCharsets.UTF_8)

        private fun rpIdHash(): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(rpId.toByteArray(StandardCharsets.US_ASCII))

        /** 注册用 attestationObject（fmt=none，authData 含 AT 位与 attestedCredentialData） */
        fun attestationObjectBytes(signCount: Long): ByteArray {
            val registrationFlags = (0x01 or 0x04 or 0x40).toByte() // UP | UV | AT
            val authData = AuthenticatorData<RegistrationExtensionAuthenticatorOutput>(
                rpIdHash(), registrationFlags, signCount, attestedCredentialData
            )
            return AttestationObjectConverter(objectConverter)
                .convertToBytes(AttestationObject(authData, NoneAttestationStatement()))
        }

        /** 认证用 authenticatorData 原始字节：rpIdHash(32) || flags(1) || signCount(4, BE) */
        fun assertionAuthenticatorDataBytes(signCount: Long): ByteArray =
            ByteBuffer.allocate(37)
                .put(rpIdHash())
                .put((0x01 or 0x04).toByte()) // UP | UV
                .putInt(signCount.toInt())
                .array()

        /** 真实签名：ECDSA(SHA256withECDSA) over authData || SHA256(clientDataJSON) */
        fun sign(authenticatorDataBytes: ByteArray, clientDataJsonBytes: ByteArray): ByteArray {
            val clientDataHash = MessageDigest.getInstance("SHA-256").digest(clientDataJsonBytes)
            val signedData = ByteBuffer.allocate(authenticatorDataBytes.size + clientDataHash.size)
                .put(authenticatorDataBytes)
                .put(clientDataHash)
                .array()
            val signer = Signature.getInstance("SHA256withECDSA")
            signer.initSign(keyPair.private)
            signer.update(signedData)
            return signer.sign()
        }
    }

    private val authenticator = SoftwareAuthenticator(rpId = "localhost")
    private val credentialId = WebAuthnCodecs.base64UrlEncode(authenticator.credentialIdBytes)

    /** 登录挑战：与服务端签发行一致的挑战值（Base64URL 无填充） */
    private val loginChallengeBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val loginChallenge = WebAuthnCodecs.base64UrlEncode(loginChallengeBytes)

    private fun stubSpace(rpId: String?) {
        `when`(spaceService.getById(spaceId)).thenReturn(
            SpaceResp(
                id = "0198c0de-0000-7000-8000-000000000300",
                code = "main",
                name = "Main",
                tenantId = null,
                description = null,
                status = 1,
                createdAt = "",
                updatedAt = "",
                passkeyEnabled = true,
                passkeyRpId = rpId,
            )
        )
    }

    private fun stubChallengeRow(challengeValue: String, userVerification: Boolean = false) {
        `when`(securityStore.findActiveChallengeByChallenge(challengeValue)).thenReturn(
            WebAuthnChallengeEntity(
                id = 9L,
                tenantId = tenantId,
                challenge = challengeValue,
                userVerification = userVerification,
                expiresAt = OffsetDateTime.now().plusSeconds(120),
            )
        )
        `when`(securityStore.consumeChallengeByValue(challengeValue)).thenReturn(1)
    }

    /**
     * 终审 F-3（T10 挂账末项）：assertion 验证失败路径必须恰好落一条 PASSKEY FAIL 审计
     * （成功路径同款 ILoginAttemptService 入口；审计失败不影响主流程）。
     */
    private fun assertFailAuditRecorded() {
        val attemptCaptor = ArgumentCaptor.forClass(RecordLoginAttemptReq::class.java)
        verify(loginAttemptService).recordAttempt(
            attemptCaptor.capture() ?: RecordLoginAttemptReq(username = "x", success = false)
        )
        val attempt = attemptCaptor.value
        assertFalse(attempt.success, "验证拒例必须记录 success=false 审计")
        assertEquals(LoginTypeEnum.PASSKEY, attempt.loginType)
        assertEquals(tenantId, attempt.tenantId)
        assertEquals("alice", attempt.username)
    }

    private fun stubCredentialAndMembership(signCount: Long = 0L, publicKey: String? = authenticator.publicKeyMaterial) {
        `when`(securityStore.findWebAuthnByCredentialId(credentialId)).thenReturn(
            WebAuthnCredentialEntity(
                id = 1L,
                tenantId = tenantId,
                userId = membershipId,
                credentialId = credentialId,
                publicKey = publicKey,
                type = WebAuthnCredentialEntity.TYPE_PUBLIC_KEY,
                signCount = signCount,
            )
        )
        `when`(membershipRepository.findMembershipById(membershipId)).thenReturn(
            MembershipEntity(
                id = membershipId,
                uuid = membershipUuid,
                tenantId = tenantId,
                username = "alice",
                identityId = identityId,
                status = MembershipEntity.STATUS_ACTIVE,
            )
        )
    }

    private fun stubTenantAndIdentity(identityUuidOrNull: String?) {
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(
            TenantEntity(id = tenantId, uuid = "0198c0de-0000-7000-8000-000000000202", code = "acme", name = "Acme")
        )
        `when`(identityRepository.findIdentityById(identityId)).thenReturn(
            identityUuidOrNull?.let { IdentityEntity(id = identityId, uuid = it) }
        )
    }

    private fun stubTokenIssued(accessToken: String) {
        `when`(
            tokenService.generateToken(
                userId = membershipId,
                username = "alice",
                tenantCode = "acme",
                tenantId = tenantId,
                tenantName = "Acme",
                clientId = "acme-login-client",
                extraClaims = mapOf("identity_uuid" to identityUuid),
            )
        ).thenReturn(AuthTokenResp(accessToken = accessToken, expiresIn = 3600))
    }

    /** 用软件认证器构造一条对 {challenge, origin, signCount} 的真实断言 */
    private fun assertionRequest(
        challenge: String = loginChallenge,
        signCount: Long = 1L,
        originOverride: String? = null,
    ): WebAuthnLoginReq {
        val clientDataJsonBytes = if (originOverride == null) {
            authenticator.clientDataJsonBytes("webauthn.get", challenge)
        } else {
            """{"type":"webauthn.get","challenge":"$challenge","origin":"$originOverride"}"""
                .toByteArray(StandardCharsets.UTF_8)
        }
        val authDataBytes = authenticator.assertionAuthenticatorDataBytes(signCount)
        val signatureBytes = authenticator.sign(authDataBytes, clientDataJsonBytes)
        return WebAuthnLoginReq(
            userIdentifier = "alice",
            credentialId = credentialId,
            clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientDataJsonBytes),
            authenticatorData = WebAuthnCodecs.base64UrlEncode(authDataBytes),
            signature = WebAuthnCodecs.base64UrlEncode(signatureBytes),
        )
    }

    private fun loginRequest() = assertionRequest()

    // ---------- finishLogin：token 产出（真实密码学验证通过） ----------

    @Test
    fun `finish login success issues first party token carrying identity uuid and records passkey audit`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership(signCount = 0L)
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuid)
        stubTokenIssued("first-party-jwt")

        val resp = service.finishLogin(loginRequest(), requestHost = "localhost")

        assertTrue(resp.success, "passkey 断言成功必须置 success")
        assertEquals("first-party-jwt", resp.token, "finishLogin 成功分支必须填充一方登录 JWT")

        // T1 管道契约：clientId={tenantCode}-login-client + identity_uuid extraClaims（uuid-only 锚点）
        verify(tokenService).generateToken(
            userId = membershipId,
            username = "alice",
            tenantCode = "acme",
            tenantId = tenantId,
            tenantName = "Acme",
            clientId = "acme-login-client",
            extraClaims = mapOf("identity_uuid" to identityUuid),
        )

        // PASSKEY 登录审计
        verify(loginAttemptService).recordAttempt(
            RecordLoginAttemptReq(
                tenantId = tenantId,
                username = "alice",
                loginType = LoginTypeEnum.PASSKEY,
                success = true,
            )
        )

        // signCount 单调推进：0 → 1（断言里的计数器值）。
        // 捕获器走 ?: 兜底（Mockito 5 JSpecify + Kotlin 会拦截 null 返回，项目既有惯例）
        val credentialCaptor = ArgumentCaptor.forClass(WebAuthnCredentialEntity::class.java)
        verify(securityStore, atLeastOnce()).updateWebAuthn(credentialCaptor.capture() ?: WebAuthnCredentialEntity())
        assertEquals(1L, credentialCaptor.value.signCount, "signCount 必须推进到断言携带值")

        // 挑战单次消费
        verify(securityStore).consumeChallengeByValue(loginChallenge)
    }

    @Test
    fun `finish login fails closed when identity uuid unresolvable`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership()
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuidOrNull = null)

        assertThrows<ProblemException> { service.finishLogin(loginRequest(), requestHost = "localhost") }

        verifyNoInteractions(tokenService, loginAttemptService)
    }

    // ---------- finishLogin：验证拒例（task-10 核心） ----------

    @Test
    fun `finish login rejects tampered assertion signature`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership()
        stubChallengeRow(loginChallenge)

        val request = loginRequest()
        val tampered = WebAuthnLoginReq(
            userIdentifier = request.userIdentifier,
            credentialId = request.credentialId,
            clientDataJSON = request.clientDataJSON,
            authenticatorData = request.authenticatorData,
            // 真实签名翻一个 bit：验签必败
            signature = flipFirstByte(request.signature),
        )

        assertThrows<ProblemException> { service.finishLogin(tampered, requestHost = "localhost") }

        // 终审 F-3（T10 挂账末项）：assertion 验证失败补 FAIL 审计；token 仍不签发
        verifyNoInteractions(tokenService)
        assertFailAuditRecorded()
        verify(securityStore, never()).consumeChallengeByValue(loginChallenge)
        verify(securityStore, never()).updateWebAuthn(
            org.mockito.ArgumentMatchers.any(WebAuthnCredentialEntity::class.java) ?: WebAuthnCredentialEntity()
        )
    }

    @Test
    fun `finish login rejects unknown challenge not issued by server`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership()

        // 客户端自造挑战：服务端无签发行（findActiveChallengeByChallenge 默认返回 null）
        val forgedChallenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 7 })

        assertThrows<ProblemException> {
            service.finishLogin(assertionRequest(challenge = forgedChallenge), requestHost = "localhost")
        }

        verifyNoInteractions(tokenService, loginAttemptService)
    }

    @Test
    fun `finish login rejects assertion bound to different origin`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership()
        stubChallengeRow(loginChallenge)

        // 挑战正确但 origin 是钓鱼站点：webauthn4j OriginVerifier 必拒
        val phishingRequest = assertionRequest(originOverride = "https://phishing.example.com")

        assertThrows<ProblemException> { service.finishLogin(phishingRequest, requestHost = "localhost") }

        // 终审 F-3：origin 绑定失败同属验证拒例，补 FAIL 审计；token 仍不签发
        verifyNoInteractions(tokenService)
        assertFailAuditRecorded()
    }

    @Test
    fun `finish login rejects signCount regression`() {
        stubSpace(rpId = "localhost")
        // 存量计数器=5，断言携带 5（未推进）：webauthn4j 视为克隆信号必拒
        stubCredentialAndMembership(signCount = 5L)
        stubChallengeRow(loginChallenge)

        val staleRequest = assertionRequest(signCount = 5L)

        assertThrows<ProblemException> { service.finishLogin(staleRequest, requestHost = "localhost") }

        // 终审 F-3：signCount 回退（克隆信号）补 FAIL 审计；token 仍不签发
        verifyNoInteractions(tokenService)
        assertFailAuditRecorded()
    }

    @Test
    fun `finish login rejects replayed assertion by single use challenge consumption`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership()
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuid)
        stubTokenIssued("first-party-jwt")
        // 第一次消费成功，第二次（重放）原子消费得 0 行
        `when`(securityStore.consumeChallengeByValue(loginChallenge)).thenReturn(1).thenReturn(0)

        service.finishLogin(loginRequest(), requestHost = "localhost")

        assertThrows<ProblemException> {
            service.finishLogin(loginRequest(), requestHost = "localhost")
        }
        verify(tokenService, times(1)).generateToken(
            userId = membershipId,
            username = "alice",
            tenantCode = "acme",
            tenantId = tenantId,
            tenantName = "Acme",
            clientId = "acme-login-client",
            extraClaims = mapOf("identity_uuid" to identityUuid),
        )
    }

    @Test
    fun `finish login fails closed for legacy credential without stored public key`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership(publicKey = null)
        stubChallengeRow(loginChallenge)

        assertThrows<ProblemException> { service.finishLogin(loginRequest(), requestHost = "localhost") }

        verifyNoInteractions(tokenService, loginAttemptService)
    }

    // ---------- task-14：flow_token 回填（spec §6.3） ----------

    /** 带 flowBackfill 的服务实例（回填服务可选装配，主构造默认 null 保持既有用例零改动） */
    private fun serviceWithFlowBackfill(): WebAuthnServiceImpl = WebAuthnServiceImpl(
        securityStore = securityStore,
        membershipRepository = membershipRepository,
        spaceService = spaceService,
        tokenService = tokenService,
        tenantRepository = tenantRepository,
        identityRepository = identityRepository,
        loginAttemptService = loginAttemptService,
        flowBackfill = flowBackfill,
    )

    @Test
    fun `finish login with flow token backfills primary factor and attaches continuation`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership(signCount = 0L)
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuid)
        stubTokenIssued("first-party-jwt")
        val continuation = net.uiam.authn.flow.domain.resp.FlowInstanceResp(
            flowToken = "ftok-passkey", state = "PENDING",
            currentStage = net.uiam.authn.flow.domain.resp.StageDescriptor(
                bindingUuid = "b-mfa", stageType = "MFA_VALIDATE", title = "MFA 二次验证",
            ),
        )
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-passkey", membershipId, membershipId))
            .thenReturn(continuation)

        val request = loginRequest().copy(flowToken = "ftok-passkey")
        val resp = serviceWithFlowBackfill().finishLogin(request, requestHost = "localhost")

        assertTrue(resp.success)
        // H1（修复轮 1）：flow 契约下登录未完成（补 MFA）→ 旧字段登录 token 置空
        assertNull(resp.token, "PENDING continuation 时旧字段 token 必须置空（服务端硬强制）")
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-passkey", membershipId, membershipId)
        assertEquals("PENDING", resp.flow?.state, "响应 flow 字段挂 continuation")
        assertEquals("MFA_VALIDATE", resp.flow?.currentStage?.stageType)
        assertNull(resp.flow?.result, "flow 字段不重复下发 token")
    }

    @Test
    fun `finish login with expired flow session continues without flow`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership(signCount = 0L)
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuid)
        stubTokenIssued("first-party-jwt")
        `when`(flowBackfill.recordPrimaryFactorLenient("expired", membershipId, membershipId)).thenReturn(null)

        val request = loginRequest().copy(flowToken = "expired")
        val resp = serviceWithFlowBackfill().finishLogin(request, requestHost = "localhost")

        assertTrue(resp.success, "flow 会话过期不得中断已成功的 passkey 登录")
        assertEquals("first-party-jwt", resp.token)
        assertNull(resp.flow)
    }

    @Test
    fun `finish login without flow token skips backfill`() {
        stubSpace(rpId = "localhost")
        stubCredentialAndMembership(signCount = 0L)
        stubChallengeRow(loginChallenge)
        stubTenantAndIdentity(identityUuid)
        stubTokenIssued("first-party-jwt")

        val resp = serviceWithFlowBackfill().finishLogin(loginRequest(), requestHost = "localhost")

        assertTrue(resp.success)
        assertNull(resp.flow)
        verifyNoInteractions(flowBackfill)
    }

    // ---------- finishRegistration：attestation 验证（task-10 补齐） ----------

    @Test
    fun `finish registration verifies attestation and stores real credential id and public key`() {
        stubSpace(rpId = "localhost")
        `when`(securityStore.countWebAuthnByUserId(membershipId)).thenReturn(0L)

        val registrationChallengeBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val registrationChallenge = WebAuthnCodecs.base64UrlEncode(registrationChallengeBytes)
        stubChallengeRow(registrationChallenge)
        `when`(
            securityStore.findWebAuthnByCredentialId(credentialId)
        ).thenReturn(null)

        val clientDataJsonBytes = authenticator.clientDataJsonBytes("webauthn.create", registrationChallenge)
        val request = WebAuthnRegistrationReq(
            displayName = "alice passkey",
            clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientDataJsonBytes),
            attestationObject = WebAuthnCodecs.base64UrlEncode(authenticator.attestationObjectBytes(signCount = 0)),
            transports = listOf("internal"),
        )

        val result = service.finishRegistration(request, tenantId, membershipId, requestHost = "localhost")

        assertTrue(result, "attestation 验证通过必须返回 true")

        val entityCaptor = ArgumentCaptor.forClass(WebAuthnCredentialEntity::class.java)
        verify(securityStore).insertWebAuthn(entityCaptor.capture() ?: WebAuthnCredentialEntity())
        val stored = entityCaptor.value
        assertEquals(
            WebAuthnCodecs.base64UrlEncode(authenticator.credentialIdBytes),
            stored.credentialId,
            "credentialId 必须取自 authenticatorData 的真实凭证 ID，而不是 clientDataJSON 冒充"
        )
        assertEquals(
            authenticator.publicKeyMaterial,
            stored.publicKey,
            "注册必须把 attestedCredentialData 公钥材料落库（assertion 验签依据）"
        )
        assertEquals(0L, stored.signCount)
        assertEquals("none", stored.attestationType)
        assertTrue(stored.isDiscoverable)

        // 挑战单次消费
        verify(securityStore).consumeChallengeByValue(registrationChallenge)
    }

    @Test
    fun `finish registration rejects attestation without server issued challenge`() {
        stubSpace(rpId = "localhost")
        `when`(securityStore.countWebAuthnByUserId(membershipId)).thenReturn(0L)

        // 自造挑战：无签发行
        val forgedChallenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 9 })
        val clientDataJsonBytes = authenticator.clientDataJsonBytes("webauthn.create", forgedChallenge)
        val request = WebAuthnRegistrationReq(
            displayName = "alice passkey",
            clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientDataJsonBytes),
            attestationObject = WebAuthnCodecs.base64UrlEncode(authenticator.attestationObjectBytes(signCount = 0)),
            transports = null,
        )

        assertThrows<ProblemException> {
            service.finishRegistration(request, tenantId, membershipId, requestHost = "localhost")
        }

        verify(securityStore, never()).insertWebAuthn(
            org.mockito.ArgumentMatchers.any(WebAuthnCredentialEntity::class.java) ?: WebAuthnCredentialEntity()
        )
    }

    @Test
    fun `finish registration rejects attestation bound to foreign origin`() {
        stubSpace(rpId = "localhost")
        `when`(securityStore.countWebAuthnByUserId(membershipId)).thenReturn(0L)

        val registrationChallengeBytes = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val registrationChallenge = WebAuthnCodecs.base64UrlEncode(registrationChallengeBytes)
        stubChallengeRow(registrationChallenge)

        // 挑战正确但 clientDataJSON.origin 不是 https://{host}
        val clientDataJsonBytes =
            """{"type":"webauthn.create","challenge":"$registrationChallenge","origin":"https://evil.example.com"}"""
                .toByteArray(StandardCharsets.UTF_8)
        val request = WebAuthnRegistrationReq(
            displayName = "alice passkey",
            clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientDataJsonBytes),
            attestationObject = WebAuthnCodecs.base64UrlEncode(authenticator.attestationObjectBytes(signCount = 0)),
            transports = null,
        )

        assertThrows<ProblemException> {
            service.finishRegistration(request, tenantId, membershipId, requestHost = "localhost")
        }

        verify(securityStore, never()).insertWebAuthn(
            org.mockito.ArgumentMatchers.any(WebAuthnCredentialEntity::class.java) ?: WebAuthnCredentialEntity()
        )
    }

    // ---------- assertion options：RP-ID 域名铁律 ----------

    @Test
    fun `assertion options rejects host that is not registrable suffix of rpId`() {
        stubSpace(rpId = "accounts.example.com")

        assertThrows<ProblemException> {
            service.startLogin(tenantId, userIdentifier = null, requestHost = "auth.example.com")
        }
        verifyNoInteractions(tokenService)
    }

    @Test
    fun `assertion options accepts equal host or subdomain of rpId`() {
        stubSpace(rpId = "example.com")

        val subdomain = service.startLogin(tenantId, userIdentifier = null, requestHost = "auth.example.com")
        assertEquals("example.com", subdomain.rpId)

        val exact = service.startLogin(tenantId, userIdentifier = null, requestHost = "example.com")
        assertEquals("example.com", exact.rpId)
    }

    // ---------- helpers ----------

    private fun flipFirstByte(base64UrlValue: String): String {
        val bytes = WebAuthnCodecs.base64UrlDecode(base64UrlValue)
        bytes[0] = (bytes[0].toInt() xor 0x41).toByte()
        return WebAuthnCodecs.base64UrlEncode(bytes)
    }

    @BeforeEach
    fun setUp() {
        RequestContext.setSpaceId(spaceId)
        RequestContext.setTenantId(tenantId)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }
}
