package net.uiam.authn.service.impl

import com.webauthn4j.converter.AttestationObjectConverter
import com.webauthn4j.converter.AttestedCredentialDataConverter
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.data.attestation.AttestationObject
import com.webauthn4j.data.attestation.authenticator.AAGUID
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData
import com.webauthn4j.data.attestation.authenticator.AuthenticatorData
import com.webauthn4j.data.attestation.authenticator.EC2COSEKey
import com.webauthn4j.data.attestation.statement.COSEAlgorithmIdentifier
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement
import com.webauthn4j.data.extension.authenticator.RegistrationExtensionAuthenticatorOutput
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import org.springframework.mock.web.MockHttpServletRequest
import net.uiam.authn.config.CorsProperties
import net.uiam.authn.controller.WebAuthnController
import net.uiam.authn.domain.entity.WebAuthnChallengeEntity
import net.uiam.authn.domain.entity.WebAuthnCredentialEntity
import net.uiam.authn.domain.req.WebAuthnAssertionOptionsReq
import net.uiam.authn.domain.req.WebAuthnLoginReq
import net.uiam.authn.domain.req.WebAuthnRegistrationReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp
import net.uiam.authn.flow.domain.resp.StageDescriptor
import net.uiam.authn.flow.store.FlowSessionState
import net.uiam.authn.flow.store.InMemoryFlowSessionStore
import net.uiam.authn.repository.SecurityRepository
import net.uiam.authn.service.IFlowBackfillService
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.support.PasskeyRateLimiter
import net.uiam.authn.support.QrClientIpResolver
import net.uiam.authn.util.WebAuthnCodecs
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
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
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime

/**
 * 跨子域 WebAuthn Origin 校验与无 TenantResolverFilter 上下文解析测试（Task 4）。
 */
class WebAuthnCrossOriginTest {

    private val tenantId = 202L
    private val spaceId = 300L
    private val spaceUuid = "0198c0de-0000-7000-8000-000000000300"
    private val membershipId = 101L
    private val membershipUuid = "0198c0de-0000-7000-8000-000000000501"
    private val identityId = 55L
    private val identityUuid = "0198c0de-0000-7000-8000-000000000500"

    private val securityStore: SecurityRepository = mock(SecurityRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val tokenService: ITokenService = mock(ITokenService::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val identityRepository: IdentityRepository = mock(IdentityRepository::class.java)
    private val loginAttemptService: ILoginAttemptService = mock(ILoginAttemptService::class.java)
    private val flowBackfill: IFlowBackfillService = mock(IFlowBackfillService::class.java)
    private val flowSessionStore = InMemoryFlowSessionStore()

    @Suppress("UNCHECKED_CAST")
    private val redisTemplate: RedisTemplate<String, String> = mock(RedisTemplate::class.java) as RedisTemplate<String, String>

    @Suppress("UNCHECKED_CAST")
    private val valueOps: ValueOperations<String, String> = mock(ValueOperations::class.java) as ValueOperations<String, String>

    private val rateLimiter = PasskeyRateLimiter(
        redisTemplate = redisTemplate,
        clientIpResolver = QrClientIpResolver(""),
        assertionRateLimitPerMinute = 0,
    )

    private class SoftwareAuthenticator(val rpId: String, val origin: String) {
        private val objectConverter = ObjectConverter()
        private val keyPair: KeyPair = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()
        private val secureRandom = SecureRandom()
        val credentialIdBytes: ByteArray = ByteArray(32).also { secureRandom.nextBytes(it) }
        val attestedCredentialData = AttestedCredentialData(
            AAGUID.ZERO,
            credentialIdBytes,
            EC2COSEKey.create(keyPair.public as ECPublicKey, COSEAlgorithmIdentifier.ES256)
        )
        val publicKeyMaterial: String = WebAuthnCodecs.base64UrlEncode(
            AttestedCredentialDataConverter(objectConverter).convert(attestedCredentialData)
        )

        fun clientDataJsonBytes(type: String, challenge: String): ByteArray =
            """{"type":"$type","challenge":"$challenge","origin":"$origin"}""".toByteArray(StandardCharsets.UTF_8)

        private fun rpIdHash(): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(rpId.toByteArray(StandardCharsets.US_ASCII))

        fun attestationObjectBytes(signCount: Long): ByteArray {
            val registrationFlags = (0x01 or 0x04 or 0x40).toByte()
            val authData = AuthenticatorData<RegistrationExtensionAuthenticatorOutput>(
                rpIdHash(), registrationFlags, signCount, attestedCredentialData
            )
            return AttestationObjectConverter(objectConverter)
                .convertToBytes(AttestationObject(authData, NoneAttestationStatement()))
        }

        fun assertionAuthenticatorDataBytes(signCount: Long): ByteArray =
            ByteBuffer.allocate(37)
                .put(rpIdHash())
                .put((0x01 or 0x04).toByte())
                .putInt(signCount.toInt())
                .array()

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

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun newController(
        corsOrigins: List<String> = emptyList(),
        portalBaseUrl: String = "",
    ): WebAuthnController {
        val service = WebAuthnServiceImpl(
            securityStore = securityStore,
            membershipRepository = membershipRepository,
            spaceService = spaceService,
            tokenService = tokenService,
            tenantRepository = tenantRepository,
            identityRepository = identityRepository,
            loginAttemptService = loginAttemptService,
            flowBackfill = flowBackfill,
            corsProperties = CorsProperties(enabled = true, allowedOrigins = corsOrigins),
            portalBaseUrl = portalBaseUrl,
        )
        return WebAuthnController(service, rateLimiter, spaceService, flowSessionStore)
    }

    private fun stubSpace(rpId: String, rpOrigin: String?) {
        val space = SpaceResp(
            id = spaceUuid,
            internalId = spaceId,
            code = "portal",
            name = "Portal",
            tenantId = "0198c0de-0000-7000-8000-000000000202",
            internalTenantId = tenantId,
            description = null,
            status = 1,
            createdAt = "",
            updatedAt = "",
            passkeyEnabled = true,
            passkeyRpId = rpId,
            passkeyRpOrigin = rpOrigin,
        )
        `when`(spaceService.getById(spaceId)).thenReturn(space)
        `when`(spaceService.getByUuid(spaceUuid)).thenReturn(space)
    }

    private fun stubCredentialAndChallenge(auth: SoftwareAuthenticator, challenge: String) {
        val credId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes)
        `when`(securityStore.findWebAuthnByCredentialId(credId)).thenReturn(
            WebAuthnCredentialEntity(
                id = 1L,
                tenantId = tenantId,
                userId = membershipId,
                credentialId = credId,
                publicKey = auth.publicKeyMaterial,
                type = WebAuthnCredentialEntity.TYPE_PUBLIC_KEY,
                signCount = 0L,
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
        `when`(securityStore.findActiveChallengeByChallenge(challenge)).thenReturn(
            WebAuthnChallengeEntity(
                id = 9L,
                tenantId = tenantId,
                challenge = challenge,
                userVerification = false,
                expiresAt = OffsetDateTime.now().plusSeconds(120),
            )
        )
        `when`(securityStore.consumeChallengeByValue(challenge)).thenReturn(1)
        `when`(tenantRepository.findTenantById(tenantId)).thenReturn(
            TenantEntity(id = tenantId, uuid = "0198c0de-0000-7000-8000-000000000202", code = "acme", name = "Acme")
        )
        `when`(identityRepository.findIdentityById(identityId)).thenReturn(
            IdentityEntity(id = identityId, uuid = identityUuid)
        )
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
        ).thenReturn(AuthTokenResp(accessToken = "passkey-jwt", expiresIn = 3600))
    }

    @Test
    fun `anonymous assertion options and result resolve space from X-Space-Id and accept portal subdomain origin`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 1 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController()

        // 无 TenantResolverFilter：RequestContext 保持空白，仅靠 X-Space-Id Header
        val optionsReq = MockHttpServletRequest().apply {
            serverName = "api.uiam.net"
            addHeader("X-Space-Id", spaceUuid)
            addHeader("Origin", "https://auth.uiam.net")
        }
        val options = controller.assertionOptions(WebAuthnAssertionOptionsReq(userIdentifier = null), optionsReq)
        assertEquals("uiam.net", options.rpId)

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)
        val resultReq = MockHttpServletRequest().apply {
            serverName = "api.uiam.net"
            addHeader("X-Space-Id", spaceUuid)
            addHeader("Origin", "https://auth.uiam.net")
        }
        val resp = controller.assertionResult(
            WebAuthnLoginReq(
                userIdentifier = "alice",
                credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                signature = WebAuthnCodecs.base64UrlEncode(sig),
            ),
            resultReq
        )

        assertTrue(resp.success)
        assertEquals("passkey-jwt", resp.token)
        assertNull(RequestContext.getTenantId(), "匿名调用完成后不得泄漏 RequestContext.tenantId")
        assertNull(RequestContext.getSpaceId(), "匿名调用完成后不得泄漏 RequestContext.spaceId")
    }

    @Test
    fun `assertion result accepts origin from portalBaseUrl even when space passkeyRpOrigin is null`() {
        stubSpace(rpId = "uiam.net", rpOrigin = null)
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 11 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController(portalBaseUrl = "https://auth.uiam.net")

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)
        val resp = controller.assertionResult(
            WebAuthnLoginReq(
                userIdentifier = "alice",
                credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                signature = WebAuthnCodecs.base64UrlEncode(sig),
                spaceId = spaceUuid,
            ),
            MockHttpServletRequest().apply {
                serverName = "api.uiam.net"
                addHeader("Origin", "https://auth.uiam.net")
            }
        )

        assertTrue(resp.success)
        assertEquals("passkey-jwt", resp.token)
    }

    @Test
    fun `assertion options and result resolve space from body space_id and accept dev localhost origin in CORS allowlist`() {
        stubSpace(rpId = "localhost", rpOrigin = null)
        val auth = SoftwareAuthenticator(rpId = "localhost", origin = "http://localhost:3003")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 12 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController(
            corsOrigins = listOf("http://localhost:3000", "http://localhost:3003"),
            portalBaseUrl = "",
        )

        val options = controller.assertionOptions(
            WebAuthnAssertionOptionsReq(userIdentifier = null, spaceId = spaceUuid),
            MockHttpServletRequest().apply {
                serverName = "localhost"
                addHeader("Origin", "http://localhost:3003")
            }
        )
        assertEquals("localhost", options.rpId)

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)
        val resp = controller.assertionResult(
            WebAuthnLoginReq(
                userIdentifier = "alice",
                credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                signature = WebAuthnCodecs.base64UrlEncode(sig),
                spaceId = spaceUuid,
            ),
            MockHttpServletRequest().apply {
                serverName = "localhost"
                addHeader("Origin", "http://localhost:3003")
            }
        )

        assertTrue(resp.success)
        assertEquals("passkey-jwt", resp.token)
    }

    @Test
    fun `assertion result rejects unlisted evil origin with INVALID_PARAMETER even when CORS contains wildcard`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://evil.example.com")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 2 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController(corsOrigins = listOf("*"))

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)
        val resultReq = MockHttpServletRequest().apply {
            serverName = "api.uiam.net"
            addHeader("X-Space-Id", spaceUuid)
            addHeader("Origin", "https://evil.example.com")
        }

        val ex = assertThrows<ProblemException> {
            controller.assertionResult(
                WebAuthnLoginReq(
                    userIdentifier = "alice",
                    credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                    signature = WebAuthnCodecs.base64UrlEncode(sig),
                ),
                resultReq
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
        verifyNoInteractions(tokenService)
    }

    @Test
    fun `assertion result rejects allowlisted origin when rpId does not match origin host`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://other.example.com")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 13 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController(corsOrigins = listOf("https://other.example.com"))

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)

        val ex = assertThrows<ProblemException> {
            controller.assertionResult(
                WebAuthnLoginReq(
                    userIdentifier = "alice",
                    credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                    signature = WebAuthnCodecs.base64UrlEncode(sig),
                    spaceId = spaceUuid,
                ),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("Origin", "https://other.example.com")
                }
            )
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, ex.code)
        verifyNoInteractions(tokenService)
    }

    @Test
    fun `assertion result resolves space from flow_token and backfills primary factor`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 14 })
        stubCredentialAndChallenge(auth, challenge)

        flowSessionStore.create(
            FlowSessionState(
                flowToken = "ftok-cross",
                flowInternalId = 1L,
                flowSlug = "default-authentication",
                designation = "AUTHENTICATION",
                tenantInternalId = tenantId,
                tenantCode = "acme",
                tenantName = "Acme",
                spaceInternalId = spaceId,
                spaceUuid = spaceUuid,
                appClientId = "app-1",
                appUuid = "app-uuid",
                clientIp = "127.0.0.1",
                userAgent = "JUnit",
                currentBindingUuid = "b-id",
                hardExpiresAt = Instant.now().plusSeconds(600),
            ),
            Duration.ofMinutes(15),
        )
        val continuation = FlowInstanceResp(
            flowToken = "ftok-cross",
            state = "PENDING",
            currentStage = StageDescriptor(bindingUuid = "b-mfa", stageType = "MFA_VALIDATE", title = "MFA"),
        )
        `when`(flowBackfill.recordPrimaryFactorLenient("ftok-cross", membershipId, membershipId))
            .thenReturn(continuation)

        val controller = newController()
        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)

        // 不传 X-Space-Id 与 body.spaceId，仅靠 flow_token 解析空间
        val resp = controller.assertionResult(
            WebAuthnLoginReq(
                userIdentifier = "alice",
                credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                signature = WebAuthnCodecs.base64UrlEncode(sig),
                flowToken = "ftok-cross",
            ),
            MockHttpServletRequest().apply {
                serverName = "api.uiam.net"
                addHeader("Origin", "https://auth.uiam.net")
            }
        )

        assertTrue(resp.success)
        assertNull(resp.token, "PENDING continuation 时旧字段 token 必须置空")
        assertEquals("PENDING", resp.flow?.state)
        verify(flowBackfill).recordPrimaryFactorLenient("ftok-cross", membershipId, membershipId)
        assertNull(RequestContext.getTenantId())
        assertNull(RequestContext.getSpaceId())
    }

    @Test
    fun `attestation result accepts cross-subdomain Origin in portalBaseUrl and stores credential`() {
        stubSpace(rpId = "uiam.net", rpOrigin = null)
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 15 })
        stubCredentialAndChallenge(auth, challenge)
        `when`(securityStore.countWebAuthnByUserId(membershipId)).thenReturn(0L)
        val credId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes)
        `when`(securityStore.findWebAuthnByCredentialId(credId)).thenReturn(null)

        val controller = newController(portalBaseUrl = "https://auth.uiam.net")

        RequestContext.setTenantId(tenantId)
        RequestContext.setUserId(membershipId)

        val clientData = auth.clientDataJsonBytes("webauthn.create", challenge)
        val req = MockHttpServletRequest().apply {
            serverName = "api.uiam.net"
            addHeader("X-Space-Id", spaceUuid)
            addHeader("Origin", "https://auth.uiam.net")
        }

        val result = controller.attestationResult(
            WebAuthnRegistrationReq(
                displayName = "Cross-Subdomain Passkey",
                clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                attestationObject = WebAuthnCodecs.base64UrlEncode(auth.attestationObjectBytes(0L)),
            ),
            req
        )

        assertTrue(result)
        val captor = ArgumentCaptor.forClass(WebAuthnCredentialEntity::class.java)
        verify(securityStore).insertWebAuthn(captor.capture() ?: WebAuthnCredentialEntity())
        assertEquals(credId, captor.value.credentialId)
    }

    @Test
    fun `attestation result rejects missing origin header with INVALID_PARAMETER`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 3 })
        stubCredentialAndChallenge(auth, challenge)
        `when`(securityStore.countWebAuthnByUserId(membershipId)).thenReturn(0L)

        val controller = newController()

        RequestContext.setTenantId(tenantId)
        RequestContext.setUserId(membershipId)
        RequestContext.setSpaceId(spaceId)

        val clientData = auth.clientDataJsonBytes("webauthn.create", challenge)
        val req = MockHttpServletRequest().apply { serverName = "api.uiam.net" }

        val ex = assertThrows<ProblemException> {
            controller.attestationResult(
                WebAuthnRegistrationReq(
                    displayName = "My Passkey",
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    attestationObject = WebAuthnCodecs.base64UrlEncode(auth.attestationObjectBytes(0L)),
                ),
                req
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
    }

    @Test
    fun `attestation result rejects X-Space-Id belonging to another tenant`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 16 })

        val controller = newController(portalBaseUrl = "https://auth.uiam.net")

        RequestContext.setTenantId(999L)
        RequestContext.setUserId(membershipId)

        val clientData = auth.clientDataJsonBytes("webauthn.create", challenge)
        val req = MockHttpServletRequest().apply {
            serverName = "api.uiam.net"
            addHeader("X-Space-Id", spaceUuid)
            addHeader("Origin", "https://auth.uiam.net")
        }

        val ex = assertThrows<ProblemException> {
            controller.attestationResult(
                WebAuthnRegistrationReq(
                    displayName = "Wrong Tenant",
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    attestationObject = WebAuthnCodecs.base64UrlEncode(auth.attestationObjectBytes(0L)),
                ),
                req
            )
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
    }

    @Test
    fun `assertion options rejects unlisted subdomain, wrong port or scheme, and malformed or userinfo origin`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val controller = newController(corsOrigins = listOf("http://localhost:3003"))

        // 1. 同父域未入白名单的子域（虽匹配 rpId 后缀 uiam.net，但不在 allowlist 中）
        val unlistedSubdomain = assertThrows<ProblemException> {
            controller.assertionOptions(
                WebAuthnAssertionOptionsReq(spaceId = spaceUuid),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("Origin", "https://evil.uiam.net")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, unlistedSubdomain.code)

        // 2. 端口不匹配
        val wrongPort = assertThrows<ProblemException> {
            controller.assertionOptions(
                WebAuthnAssertionOptionsReq(spaceId = spaceUuid),
                MockHttpServletRequest().apply {
                    serverName = "localhost"
                    addHeader("Origin", "http://localhost:9999")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, wrongPort.code)

        // 3. 协议不匹配（http vs https）
        val wrongScheme = assertThrows<ProblemException> {
            controller.assertionOptions(
                WebAuthnAssertionOptionsReq(spaceId = spaceUuid),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("Origin", "http://auth.uiam.net")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, wrongScheme.code)

        // 4. 带 userinfo / path / 空白的畸形 Origin（不允许静默回退到 serverName）
        listOf("https://user@auth.uiam.net", "https://auth.uiam.net/login", "   ").forEach { badOrigin ->
            val malformed = assertThrows<ProblemException> {
                controller.assertionOptions(
                    WebAuthnAssertionOptionsReq(spaceId = spaceUuid),
                    MockHttpServletRequest().apply {
                        serverName = "auth.uiam.net"
                        addHeader("Origin", badOrigin)
                    }
                )
            }
            assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, malformed.code, "badOrigin=$badOrigin")
        }

        // 5. 白名单内 Origin 但 host 不匹配 rpId
        val otherController = newController(corsOrigins = listOf("https://other.example.com"))
        val rpMismatch = assertThrows<ProblemException> {
            otherController.assertionOptions(
                WebAuthnAssertionOptionsReq(spaceId = spaceUuid),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("Origin", "https://other.example.com")
                }
            )
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, rpMismatch.code)
    }

    @Test
    fun `assertion options and result reject mismatched X-Space-Id header and body space_id`() {
        stubSpace(rpId = "uiam.net", rpOrigin = "https://auth.uiam.net")
        val otherSpaceUuid = "0198c0de-0000-7000-8000-000000000999"
        val auth = SoftwareAuthenticator(rpId = "uiam.net", origin = "https://auth.uiam.net")
        val challenge = WebAuthnCodecs.base64UrlEncode(ByteArray(32) { 17 })
        stubCredentialAndChallenge(auth, challenge)

        val controller = newController()

        val optionsEx = assertThrows<ProblemException> {
            controller.assertionOptions(
                WebAuthnAssertionOptionsReq(spaceId = otherSpaceUuid),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("X-Space-Id", spaceUuid)
                    addHeader("Origin", "https://auth.uiam.net")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, optionsEx.code)

        val clientData = auth.clientDataJsonBytes("webauthn.get", challenge)
        val authData = auth.assertionAuthenticatorDataBytes(1L)
        val sig = auth.sign(authData, clientData)
        val resultEx = assertThrows<ProblemException> {
            controller.assertionResult(
                WebAuthnLoginReq(
                    userIdentifier = "alice",
                    credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                    signature = WebAuthnCodecs.base64UrlEncode(sig),
                    spaceId = otherSpaceUuid,
                ),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("X-Space-Id", spaceUuid)
                    addHeader("Origin", "https://auth.uiam.net")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, resultEx.code)

        // 服务层直调：RequestContext.spaceId 与 request.spaceId 不一致同样拒绝
        val service = WebAuthnServiceImpl(
            securityStore = securityStore,
            membershipRepository = membershipRepository,
            spaceService = spaceService,
            tokenService = tokenService,
            tenantRepository = tenantRepository,
            identityRepository = identityRepository,
            loginAttemptService = loginAttemptService,
            portalBaseUrl = "https://auth.uiam.net",
        )
        RequestContext.setSpaceId(spaceId)
        val serviceEx = assertThrows<ProblemException> {
            service.finishLogin(
                WebAuthnLoginReq(
                    userIdentifier = "alice",
                    credentialId = WebAuthnCodecs.base64UrlEncode(auth.credentialIdBytes),
                    clientDataJSON = WebAuthnCodecs.base64UrlEncode(clientData),
                    authenticatorData = WebAuthnCodecs.base64UrlEncode(authData),
                    signature = WebAuthnCodecs.base64UrlEncode(sig),
                    spaceId = otherSpaceUuid,
                ),
                requestHost = "api.uiam.net",
                requestOrigin = "https://auth.uiam.net",
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, serviceEx.code)
    }

    @Test
    fun `assertion result rejects anonymous request missing both X-Space-Id and space_id with INVALID_PARAMETER`() {
        val controller = newController()
        val ex = assertThrows<ProblemException> {
            controller.assertionResult(
                WebAuthnLoginReq(
                    userIdentifier = "alice",
                    credentialId = "cred-1",
                    clientDataJSON = "Y2Q",
                    authenticatorData = "YWQ",
                    signature = "c2ln",
                    spaceId = null,
                ),
                MockHttpServletRequest().apply {
                    serverName = "api.uiam.net"
                    addHeader("Origin", "https://auth.uiam.net")
                }
            )
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
    }
}
