package net.uiam.authn.service.impl

import com.webauthn4j.WebAuthnManager
import com.webauthn4j.converter.AttestedCredentialDataConverter
import com.webauthn4j.converter.CollectedClientDataConverter
import com.webauthn4j.converter.exception.DataConversionException
import com.webauthn4j.converter.util.ObjectConverter
import com.webauthn4j.credential.CredentialRecordImpl
import com.webauthn4j.data.AuthenticationParameters
import com.webauthn4j.data.AuthenticationRequest
import com.webauthn4j.data.RegistrationParameters
import com.webauthn4j.data.RegistrationRequest
import com.webauthn4j.data.attestation.authenticator.AttestedCredentialData
import com.webauthn4j.data.attestation.statement.NoneAttestationStatement
import com.webauthn4j.data.client.Origin
import com.webauthn4j.data.client.challenge.DefaultChallenge
import com.webauthn4j.server.ServerProperty
import com.webauthn4j.verifier.exception.VerificationException
import net.uiam.authn.config.CorsProperties
import net.uiam.authn.domain.entity.WebAuthnChallengeEntity
import net.uiam.authn.domain.entity.WebAuthnCredentialEntity
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.authn.domain.enums.LoginTypeEnum
import net.uiam.authn.domain.req.WebAuthnLoginReq
import net.uiam.authn.domain.req.WebAuthnRegistrationReq
import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.*
import net.uiam.authn.repository.SecurityRepository
import net.uiam.authn.service.ILoginAttemptService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.IWebAuthnService
import net.uiam.authn.service.blocksLegacyLoginToken
import net.uiam.authn.util.WebAuthnCodecs
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.util.validateRpIdMatchesHost
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.net.URI
import java.net.URISyntaxException
import java.security.SecureRandom
import java.time.OffsetDateTime

/**
 * WebAuthn/Passkey 服务实现
 *
 * V2.0 更新：使用新的三层身份模型
 *
 * 配置优先级（从高到低）：
 * 1. Space 级别配置（uiam_spaces.*）
 * 2. 默认配置
 *
 * 限制：
 * - 每个 Space 独立开启/关闭 Passkey
 * - 每个用户只能有一个 Passkey（全局限制）
 *
 * task-10（human-oidc-login）：assertion/attestation 密码学验证闭环
 * - 注册（finishRegistration）：webauthn4j 全量验证 attestation
 *   （type=webauthn.create、挑战全等、origin 绑定、rpIdHash、UP/UV 位），
 *   落库真实 credentialId / COSE 公钥材料 / aaguid / signCount / backup 标志；
 * - 登录（finishLogin）：webauthn4j 全量验证 assertion
 *   （签名 over authData||SHA256(clientDataJSON)、挑战全等、origin=`https://{host}`、
 *   rpIdHash、UP/UV 位、signCount 单调），失败一律 throwError，不产 token；
 * - 挑战：服务端签发的 256-bit 随机串（SecureRandom），精确等值查找 + 原子单次消费
 *   （验证通过后 DELETE，重放/并发第二次使用必被拒）。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Service
open class WebAuthnServiceImpl(
    private val securityStore: SecurityRepository,
    private val membershipRepository: MembershipRepository,
    private val spaceService: ISpaceService,
    private val tokenService: ITokenService,
    private val tenantRepository: TenantRepository,
    private val identityRepository: IdentityRepository,
    private val loginAttemptService: ILoginAttemptService,
    private val eventPublisher: ApplicationEventPublisher? = null,
    // task-14（可选装配，同 eventPublisher 先例）：主因子回填服务，实现 FlowBackfillService 在 authn-biz
    private val flowBackfill: net.uiam.authn.service.IFlowBackfillService? = null,
    private val corsProperties: CorsProperties? = null,
    @Value("\${uiam.portal.base-url:}")
    private val portalBaseUrl: String = "",
) : IWebAuthnService {

    private val logger = LoggerFactory.getLogger(WebAuthnServiceImpl::class.java)

    companion object {
        // 默认配置值
        private const val DEFAULT_TIMEOUT_SECONDS = 300
        private const val DEFAULT_USER_VERIFICATION = "preferred"
        private const val DEFAULT_ATTESTATION = "none"
        private const val DEFAULT_RP_ID = "localhost"
        private const val DEFAULT_RP_NAME = "UIAM Authentication"
        private const val DEFAULT_RP_ORIGIN = "https://localhost:8443"

        /**
         * webauthn4j 验证管道（线程安全，可全局共享）。
         * 非严格模式：本 RP 的 attestation conveyance 默认 none（NoneAttestationStatementVerifier
         * 已完整校验 fmt=none/attStmt 空），不引第三方信任链；挑战/origin/rpIdHash/UP-UV/
         * assertion 签名/signCount 单调等与安全直接相关的校验全量生效。
         */
        private val webAuthnManager: WebAuthnManager = WebAuthnManager.createNonStrictWebAuthnManager()
        private val objectConverter = ObjectConverter()
        private val attestedCredentialDataConverter = AttestedCredentialDataConverter(objectConverter)
        private val collectedClientDataConverter = CollectedClientDataConverter(objectConverter)

        /** 挑战必须用密码学安全随机源（java.util.Random 可预测） */
        private val challengeRandom = SecureRandom()
    }

    override fun startRegistration(
        tenantId: Long,
        userId: Long,
        displayName: String
    ): WebAuthnRegistrationResp {
        // 1. 验证用户存在（userId 实际是 membershipId）
        val membership = membershipRepository.findMembershipById(userId)
            ?: throwError(ErrorCodeEnum.USER_NOT_FOUND, "用户不存在: $userId")

        // 2. 获取当前空间并检查 Passkey 是否启用
        val space = requirePasskeySpace()

        // 3. 检查用户是否已有 Passkey（全局限制：每个用户只能有一个）
        val existingCredentialCount = securityStore.countWebAuthnByUserId(userId)

        if (existingCredentialCount > 0) {
            throwError(ErrorCodeEnum.SYSTEM_ERROR, "您已经注册了 Passkey，每个用户只能添加一个")
        }

        // 4. 生成随机挑战
        val challenge = generateChallenge()

        // 5. 获取空间的 Passkey 配置
        val rpId = space.passkeyRpId ?: DEFAULT_RP_ID
        val rpName = space.passkeyRpName ?: space.name ?: DEFAULT_RP_NAME
        val rpOrigin = space.passkeyRpOrigin ?: DEFAULT_RP_ORIGIN
        val timeout = (space.passkeyTimeout ?: DEFAULT_TIMEOUT_SECONDS).toLong()
        val userVerification = space.passkeyUserVerification ?: DEFAULT_USER_VERIFICATION
        val attestation = space.passkeyAttestation ?: DEFAULT_ATTESTATION

        // 6. 保存挑战到数据库（注册挑战绑定用户）
        val challengeEntity = WebAuthnChallengeEntity(
            tenantId = tenantId,
            challenge = challenge,
            userId = userId,
            userVerification = userVerification == "required",
            timeoutSeconds = timeout.toInt(),
            expiresAt = OffsetDateTime.now().plusSeconds(timeout)
        )
        securityStore.insertChallenge(challengeEntity)

        // 7. 返回注册选项
        return WebAuthnRegistrationResp(
            challenge = challenge,
            rpId = rpId,
            rpName = rpName,
            user = WebAuthnUserResp(
                id = userId.toString(),
                name = membership.username ?: "",
                displayName = displayName,
                icon = null
            ),
            timeout = timeout * 1000,
            userVerification = userVerification,
            attestation = attestation,
            excludeCredentials = null,
            authenticatorSelection = WebAuthnAuthenticatorResp(
                authenticatorAttachment = null,
                requireUserVerification = userVerification == "required",
                residentKey = "preferred"
            )
        )
    }

    @Transactional
    override fun finishRegistration(
        request: WebAuthnRegistrationReq,
        tenantId: Long,
        userId: Long,
        requestHost: String?
    ): Boolean = doFinishRegistration(request, tenantId, userId, requestHost, requestOrigin = null, enforceOriginHeader = false)

    @Transactional
    override fun finishRegistration(
        request: WebAuthnRegistrationReq,
        tenantId: Long,
        userId: Long,
        requestHost: String?,
        requestOrigin: String?
    ): Boolean = doFinishRegistration(request, tenantId, userId, requestHost, requestOrigin, enforceOriginHeader = true)

    private fun doFinishRegistration(
        request: WebAuthnRegistrationReq,
        tenantId: Long,
        userId: Long,
        requestHost: String?,
        requestOrigin: String?,
        enforceOriginHeader: Boolean,
    ): Boolean {
        // 1. 当前空间必须启用 Passkey
        val space = requirePasskeySpace()
        val rpId = space.passkeyRpId ?: DEFAULT_RP_ID
        val expectedOrigin = resolveExpectedOrigin(
            enforceOriginHeader = enforceOriginHeader,
            requestOrigin = requestOrigin,
            requestHost = requestHost,
            space = space,
            rpId = rpId,
        )

        // 2. 再次检查用户是否已有 Passkey（防止并发注册）
        val existingCredentialCount = securityStore.countWebAuthnByUserId(userId)

        if (existingCredentialCount > 0) {
            throwError(ErrorCodeEnum.SYSTEM_ERROR, "您已经注册了 Passkey，每个用户只能添加一个")
        }

        // 3. 解析 clientDataJSON 得到挑战串，按服务端签发值精确查找未过期挑战
        val clientData = parseClientData(request.clientDataJSON, "attestation")
        val challengeValue = WebAuthnCodecs.base64UrlEncode(clientData.challenge.value)
        val challengeRow = securityStore.findActiveChallengeByChallenge(challengeValue)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的挑战")

        // 4. webauthn4j 全量验证 attestation：
        //    type=webauthn.create、挑战全等、origin 绑定、rpIdHash、UP/UV 位
        val registrationData = verifyOrThrow("attestation") {
            val registrationRequest = RegistrationRequest(
                WebAuthnCodecs.base64UrlDecode(request.attestationObject),
                WebAuthnCodecs.base64UrlDecode(request.clientDataJSON),
                request.transports?.toSet() ?: emptySet()
            )
            val registrationParameters = RegistrationParameters(
                ServerProperty(
                    expectedOrigin,
                    rpId,
                    DefaultChallenge(WebAuthnCodecs.base64UrlDecode(challengeRow.challenge!!))
                ),
                null,
                challengeRow.userVerification,
                true
            )
            webAuthnManager.verify(registrationRequest, registrationParameters)
        }

        // 6. 挑战单次消费（验证通过后原子 DELETE；重放/并发第二次使用必得 0 行）
        if (securityStore.consumeChallengeByValue(challengeValue) < 1) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "挑战已失效")
        }

        // 7. 提取真实凭证材料（此前用 clientDataJSON 冒充 credentialId、公钥从未落库，均为 T5 评审缺陷）
        val attestationObject = registrationData.attestationObject
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "attestation 对象缺失")
        val authenticatorData = attestationObject.authenticatorData
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "attestation 缺少 authenticatorData")
        val attestedCredentialData = authenticatorData.attestedCredentialData
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "attestation 缺少凭证公钥数据")

        val credentialId = WebAuthnCodecs.base64UrlEncode(attestedCredentialData.credentialId)
        val publicKey = WebAuthnCodecs.base64UrlEncode(
            attestedCredentialDataConverter.convert(attestedCredentialData)
        )
        val aaguid = attestedCredentialData.aaguid.toString()
        val signCount = authenticatorData.signCount

        // 8. 检查凭证是否已存在
        val existing = securityStore.findWebAuthnByCredentialId(credentialId)
        if (existing != null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证已存在")
        }

        // 9. 保存凭证（含公钥材料，assertion 验签的唯一依据）
        val credentialEntity = WebAuthnCredentialEntity(
            tenantId = tenantId,
            userId = userId,
            credentialId = credentialId,
            publicKey = publicKey,
            type = WebAuthnCredentialEntity.TYPE_PUBLIC_KEY,
            transports = request.transports?.joinToString(",") ?: WebAuthnCredentialEntity.TRANSPORT_INTERNAL,
            attestationType = attestationObject.format,
            aaguid = aaguid,
            signCount = signCount,
            userHandle = userId.toString(),
            displayName = request.displayName,
            isDiscoverable = true,
            isBackupEligible = authenticatorData.isFlagBE(),
            isBackup = authenticatorData.isFlagBS()
        )
        securityStore.insertWebAuthn(credentialEntity)

        logger.info(
            "Passkey 注册成功: membershipId={}, credentialId={}, spaceId={}", userId, credentialId, space.id
        )
        return true
    }

    override fun startLogin(
        tenantId: Long,
        userIdentifier: String?,
        requestHost: String?
    ): WebAuthnLoginResp = doStartLogin(tenantId, userIdentifier, requestHost, requestOrigin = null)

    override fun startLogin(
        tenantId: Long,
        userIdentifier: String?,
        requestHost: String?,
        requestOrigin: String?
    ): WebAuthnLoginResp = doStartLogin(tenantId, userIdentifier, requestHost, requestOrigin)

    private fun doStartLogin(
        tenantId: Long,
        userIdentifier: String?,
        requestHost: String?,
        requestOrigin: String?,
    ): WebAuthnLoginResp {
        // 1. 获取当前空间并检查 Passkey 是否启用
        val space = requirePasskeySpace()

        // 2. 生成随机挑战
        val challenge = generateChallenge()

        // 3. 获取空间的 Passkey 配置并校验 Origin / RP-ID
        val rpId = space.passkeyRpId ?: DEFAULT_RP_ID
        if (requestOrigin != null) {
            validateAndResolveOrigin(requestOrigin, space, rpId)
        } else {
            // RP-ID 域名铁律（spec §7）：rpId 必须是请求域名的可注册域后缀，违规拒绝发挑战
            validateRpIdMatchesHost(rpId, requestHost)
        }

        val rpName = space.passkeyRpName ?: space.name ?: DEFAULT_RP_NAME
        val timeout = (space.passkeyTimeout ?: DEFAULT_TIMEOUT_SECONDS).toLong()
        val userVerification = space.passkeyUserVerification ?: DEFAULT_USER_VERIFICATION

        // 4. 查找用户的凭证（如果提供了用户标识）
        val allowCredentials = if (userIdentifier != null) {
            val membership = membershipRepository.findMembershipByTenantAndUsername(tenantId, userIdentifier)

            if (membership != null) {
                val membershipId = membership.id
                if (membershipId != null) {
                    val credentials = securityStore.listWebAuthnByUserId(membershipId)

                    credentials.map { cred ->
                        WebAuthnCredentialDescriptorResp(
                            id = cred.credentialId!!,
                            type = cred.type!!,
                            transports = parseTransports(cred.transports)
                        )
                    }
                } else {
                    emptyList()
                }
            } else {
                emptyList()
            }
        } else {
            null
        }

        // 5. 保存挑战。
        //    task-10 修正：登录挑战不带 USER_ID 绑定（用户名可缺省/发现型凭证登录，发挑战时
        //    用户未知是合法语义）；验证侧改为按挑战串精确查找，配合原子单次消费实现
        //    多账号隔离与重放拒绝，不再依赖此前"存 null 行 + 按 USER_ID 查"的错配。
        val challengeEntity = WebAuthnChallengeEntity(
            tenantId = tenantId,
            challenge = challenge,
            userId = null,
            userVerification = userVerification == "required",
            timeoutSeconds = timeout.toInt(),
            expiresAt = OffsetDateTime.now().plusSeconds(timeout)
        )
        securityStore.insertChallenge(challengeEntity)

        // 6. 返回认证选项
        return WebAuthnLoginResp(
            challenge = challenge,
            rpId = rpId,
            timeout = timeout * 1000,
            userVerification = userVerification,
            allowCredentials = allowCredentials
        )
    }

    @Transactional
    override fun finishLogin(request: WebAuthnLoginReq, requestHost: String?): WebAuthnLoginResp =
        doFinishLogin(request, requestHost, requestOrigin = null, enforceOriginHeader = false)

    @Transactional
    override fun finishLogin(
        request: WebAuthnLoginReq,
        requestHost: String?,
        requestOrigin: String?
    ): WebAuthnLoginResp =
        doFinishLogin(request, requestHost, requestOrigin, enforceOriginHeader = true)

    private fun doFinishLogin(
        request: WebAuthnLoginReq,
        requestHost: String?,
        requestOrigin: String?,
        enforceOriginHeader: Boolean,
    ): WebAuthnLoginResp {
        // 1. 获取空间并检查 Passkey 是否启用
        val space = requirePasskeySpace(request.spaceId)
        val rpId = space.passkeyRpId ?: DEFAULT_RP_ID
        val expectedOrigin = resolveExpectedOrigin(
            enforceOriginHeader = enforceOriginHeader,
            requestOrigin = requestOrigin,
            requestHost = requestHost,
            space = space,
            rpId = rpId,
        )

        // 2. 查找凭证
        val credential = securityStore.findWebAuthnByCredentialId(request.credentialId)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证不存在")

        // 3. 凭证必须有注册时落库的公钥材料（task-10：assertion 验签唯一依据；
        //    历史脏数据无公钥即 fail-closed，须重新注册）
        val publicKeyBase64 = credential.publicKey?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证缺少公钥材料，请重新注册 Passkey")
        val attestedCredentialData = restoreAttestedCredentialData(publicKeyBase64)

        // 4. 查找用户（credential.userId 实际是 membershipId）
        val credentialUserId = credential.userId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证用户ID为空")
        val membership = membershipRepository.findMembershipById(credentialUserId)
            ?: throwError(ErrorCodeEnum.USER_NOT_FOUND, "用户不存在: $credentialUserId")
        if (space.internalTenantId != null && membership.tenantId != space.internalTenantId) {
            throwError(ErrorCodeEnum.ACCESS_DENIED, "凭证所属租户与当前空间不符")
        }

        // 5. 按服务端签发值精确查找未过期挑战（clientDataJSON.challenge 原样等值匹配）
        val clientData = parseClientData(request.clientDataJSON, "assertion")
        val challengeValue = WebAuthnCodecs.base64UrlEncode(clientData.challenge.value)
        val challengeRow = securityStore.findActiveChallengeByChallenge(challengeValue)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的挑战")

        // 6. webauthn4j 全量验证 assertion：
        //    type=webauthn.get、挑战全等（对服务端签发值）、origin 绑定、
        //    rpIdHash、UP/UV 位、签名（authData||SHA256(clientDataJSON) 对注册公钥验签）、
        //    signCount 单调（webauthn4j 规则：任一方非零时新值必须严格大于存量）
        val authenticationData = try {
            verifyOrThrow("assertion") {
                val credentialRecord = CredentialRecordImpl(
                    NoneAttestationStatement(),
                    true,
                    credential.isBackupEligible,
                    credential.isBackup,
                    credential.signCount,
                    attestedCredentialData,
                    null,
                    null,
                    null,
                    null
                )
                val authenticationRequest = AuthenticationRequest(
                    WebAuthnCodecs.base64UrlDecode(request.credentialId),
                    request.userHandle?.let { WebAuthnCodecs.base64UrlDecode(it) },
                    WebAuthnCodecs.base64UrlDecode(request.authenticatorData),
                    WebAuthnCodecs.base64UrlDecode(request.clientDataJSON),
                    null,
                    WebAuthnCodecs.base64UrlDecode(request.signature)
                )
                val authenticationParameters = AuthenticationParameters(
                    ServerProperty(
                        expectedOrigin,
                        rpId,
                        DefaultChallenge(WebAuthnCodecs.base64UrlDecode(challengeRow.challenge!!))
                    ),
                    credentialRecord,
                    // allowCredentials=null 表示不限制凭证列表（allowCredentials 归属校验由
                    // 本服务按 credentialId 精确查库完成）；传空列表会被 webauthn4j 判为一票否决
                    null,
                    challengeRow.userVerification,
                    true
                )
                webAuthnManager.verify(authenticationRequest, authenticationParameters)
            }
        } catch (e: Exception) {
            // T10 挂账末项（终审 F-3）：验证失败补 FAIL 审计（可观测/防爆破），不改变原异常语义
            recordFailedLoginAttempt(membership, request, "assertion 验证失败")
            throw e
        }

        // 8. 挑战单次消费（验证通过后原子 DELETE；重放/并发第二次使用必得 0 行）
        if (securityStore.consumeChallengeByValue(challengeValue) < 1) {
            recordFailedLoginAttempt(membership, request, "挑战已失效（重放或并发重复使用）")
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "挑战已失效")
        }

        // 9. 更新凭证信息（signCount 单调推进到本断言的值，杜绝计数器回放）
        val presentedSignCount = authenticationData.authenticatorData?.signCount
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "assertion 缺少 authenticatorData")
        credential.signCount = presentedSignCount
        credential.lastUsedAt = OffsetDateTime.now()
        securityStore.updateWebAuthn(credential)

        // 10. 签发一方登录 JWT（T1 管道）：经 ITokenService 按当前租户签发，
        //     clientId 固定 "{tenantCode}-login-client"，identity_uuid 作为 uuid-only 身份锚点
        //     进 extraClaims；identity 解析不到即 fail-closed 拒发（T3 评审先例），绝不静默降级
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员关系缺少 id")
        val publicMembershipId = membership.uuid ?: membershipId.toString()
        val tenantId = membership.tenantId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员关系缺少租户")
        val tenant = tenantRepository.findTenantById(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: $tenantId")
        val identityUuid = membership.identityId
            ?.let { identityRepository.findIdentityById(it)?.uuid }
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "成员关系对应身份不存在或缺少 uuid")

        val tenantCode = tenant.code
        val authToken = tokenService.generateToken(
            userId = membershipId,
            username = membership.username ?: "",
            tenantCode = tenantCode,
            tenantId = tenant.id,
            tenantName = tenant.name,
            clientId = "${tenantCode ?: "system"}-login-client",
            extraClaims = mapOf("identity_uuid" to identityUuid),
        )

        // PASSKEY 登录审计（沿用模块内 ILoginAttemptService 入口；审计失败不影响主流程）
        try {
            loginAttemptService.recordAttempt(
                RecordLoginAttemptReq(
                    tenantId = tenantId,
                    username = membership.username ?: "unknown",
                    loginType = LoginTypeEnum.PASSKEY,
                    success = true,
                )
            )
        } catch (e: Exception) {
            logger.warn("Passkey login audit recording failed: {}", e.message)
        }

        logger.info(
            "Passkey 登录成功: membershipId={}, credentialId={}, signCount={}, spaceId={}",
            membershipId, request.credentialId, presentedSignCount, space.id
        )

        // 11. 返回认证结果
        // task-14（spec §6.3）：请求携带 flow_token 时，assertion 验证成功、membership
        // 内部 id 在手处回填主因子证据（策略补 MFA 落点）。宽松口径：flow 会话过期 →
        // null → 无 flow 继续（不炸掉已成功的 passkey 登录）；FLOW_STAGE_INVALID 等
        // 传播（用户需看到拒绝）。continuation 的 result 剥离。
        // H1/M1（修复轮 1）：PENDING（需补 MFA）/ DENIED（策略拒绝）→ 旧字段登录 token
        // 置空（服务端硬强制；页面按"旧字段空 + flow"切 MFA/拒绝面板）。
        val flowResp = request.flowToken?.takeIf { it.isNotBlank() }?.let { flowToken ->
            flowBackfill?.recordPrimaryFactorLenient(flowToken, membershipId, membershipId)
        }
        return WebAuthnLoginResp(
            challenge = "",
            rpId = rpId,
            timeout = 0,
            success = true,
            user = WebAuthnUserResp(
                id = publicMembershipId,
                name = membership.username ?: "",
                displayName = membership.username ?: "",
                icon = null
            ),
            token = if (flowResp?.blocksLegacyLoginToken() == true) null else authToken.accessToken,
            flow = flowResp?.copy(result = null),
        )
    }

    /**
     * PASSKEY 登录失败审计（终审 F-3 / T10 挂账末项）。
     *
     * 与成功路径同一 ILoginAttemptService 入口：assertion 验证失败（签名/挑战/origin/
     * signCount 任一不过）与挑战重放均落 FAIL 记录，供防爆破与安全观测；
     * 审计失败不影响主流程（不吞原异常、不抛审计异常）。
     */
    private fun recordFailedLoginAttempt(membership: MembershipEntity, request: WebAuthnLoginReq, failureReason: String) {
        try {
            loginAttemptService.recordAttempt(
                RecordLoginAttemptReq(
                    tenantId = membership.tenantId,
                    username = membership.username ?: request.userIdentifier ?: "unknown",
                    loginType = LoginTypeEnum.PASSKEY,
                    success = false,
                    failureReason = failureReason,
                )
            )
        } catch (e: Exception) {
            logger.warn("Passkey login failure audit recording failed: {}", e.message)
        }
    }

    override fun getUserCredentials(userId: Long): List<WebAuthnCredentialResp> {
        // 获取空间并检查 Passkey 是否启用
        val spaceId = RequestContext.getSpaceId()
        val space = if (spaceId != null) spaceService.getById(spaceId) else null

        if (space == null || !space.passkeyEnabled) {
            return emptyList()
        }

        val credentials = securityStore.listWebAuthnByUserIdOrdered(userId)

        return credentials.map { cred ->
            WebAuthnCredentialResp(
                credentialId = cred.credentialId!!,
                type = cred.type!!,
                displayName = cred.displayName ?: "未命名设备",
                transports = parseTransports(cred.transports),
                attestationType = cred.attestationType!!,
                aaguid = cred.aaguid,
                isDiscoverable = cred.isDiscoverable,
                isBackup = cred.isBackup,
                isBackupEligible = cred.isBackupEligible,
                lastUsedAt = cred.lastUsedAt,
                createdAt = cred.createdAt!!,
                iconUrl = cred.iconUrl
            )
        }
    }

    @Transactional
    override fun deleteCredential(userId: Long, credentialId: String): Boolean {
        val rows = securityStore.deleteWebAuthnByUserIdAndCredentialId(userId, credentialId)

        if (rows > 0) {
            logger.info("Passkey 已删除: userId={}, credentialId={}", userId, credentialId)
            // account-anomaly S3：passkey 与 MFA 因子同语义的接管信号
            runCatching {
                eventPublisher?.publishEvent(
                    AccountSecurityChangedEvent(
                        changeType = "MFA_FACTOR_REMOVED",
                        userId = userId,
                        username = null,
                        operatorId = RequestContext.getUserId(),
                        operatorUsername = RequestContext.getUsername().ifBlank { null },
                        detail = "passkey",
                        tenantId = RequestContext.getTenantId()
                    )
                )
            }.onFailure {
                logger.warn("账号安全变更事件发布失败: credentialId={}, err={}", credentialId, it.message)
            }
            return true
        }

        return false
    }

    @Transactional
    override fun updateDisplayName(userId: Long, credentialId: String, displayName: String): Boolean {
        val rows = securityStore.updateWebAuthnDisplayName(userId, credentialId, displayName)

        if (rows > 0) {
            logger.info(
                "Passkey 显示名称已更新: userId={}, credentialId={}, displayName={}",
                userId, credentialId, displayName
            )
            return true
        }

        return false
    }

    // ================================ 验证管道（task-10） ================================

    /**
     * 当前空间的 Passkey 门禁：优先使用已解析的 RequestContext.spaceId（并在同时传入 [spaceUuidHint] 时校验一致），
     * 上下文未设置时按 [spaceUuidHint] 解析；上下文缺失/空间不存在/未启用 Passkey 一律拒绝。
     */
    private fun requirePasskeySpace(spaceUuidHint: String? = null): SpaceResp {
        val trimmedHint = spaceUuidHint?.trim()?.takeIf { it.isNotEmpty() }
        val contextSpaceId = RequestContext.getSpaceId()
        val space = if (contextSpaceId != null) {
            val contextSpace = spaceService.getById(contextSpaceId)
                ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "空间不存在: $contextSpaceId")
            if (trimmedHint != null && contextSpace.id != trimmedHint) {
                throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间上下文与请求 space_id 不一致")
            }
            contextSpace
        } else if (trimmedHint != null) {
            runWithoutTenantFilter { spaceService.getByUuid(trimmedHint) }
                ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在: $trimmedHint")
        } else {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少空间标识 space_id")
        }

        if (!space.passkeyEnabled) {
            throwError(ErrorCodeEnum.SYSTEM_ERROR, "当前空间未启用 Passkey 登录")
        }

        return space
    }

    private data class ParsedOrigin(
        val scheme: String,
        val host: String,
        val effectivePort: Int,
        val canonicalOrigin: String,
    )

    private fun resolveExpectedOrigin(
        enforceOriginHeader: Boolean,
        requestOrigin: String?,
        requestHost: String?,
        space: SpaceResp,
        rpId: String,
    ): Origin {
        if (!enforceOriginHeader) {
            val host = requestHost?.takeIf { it.isNotBlank() }
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "请求 host 缺失，无法绑定 passkey origin")
            validateRpIdMatchesHost(rpId, host)
            return Origin("https://$host")
        }

        return validateAndResolveOrigin(requestOrigin, space, rpId)
    }

    private fun validateAndResolveOrigin(
        requestOrigin: String?,
        space: SpaceResp,
        rpId: String,
    ): Origin {
        val parsed = parseRequestOrigin(requestOrigin)
        val allowlist = buildOriginAllowlist(space)
        if (parsed !in allowlist) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "不支持的 Passkey Origin: %s", requestOrigin)
        }
        validateRpIdMatchesHost(rpId, parsed.host)
        return Origin(parsed.canonicalOrigin)
    }

    private fun buildOriginAllowlist(space: SpaceResp): Set<ParsedOrigin> {
        val rawCandidates = listOfNotNull(space.passkeyRpOrigin, portalBaseUrl) +
            (corsProperties?.allowedOrigins ?: emptyList())
        return rawCandidates.mapNotNull(::parseAllowlistEntry).toSet()
    }

    private fun parseRequestOrigin(rawOrigin: String?): ParsedOrigin {
        if (rawOrigin.isNullOrBlank()) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "缺少 Origin 请求头")
        }
        val trimmed = rawOrigin.trim()
        if (trimmed.contains("*")) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "非法 Origin 请求头: %s", rawOrigin)
        }
        val uri = try {
            URI(trimmed)
        } catch (ex: URISyntaxException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "非法 Origin 请求头: %s", rawOrigin)
        }
        val scheme = uri.scheme?.lowercase()
        val host = uri.host?.lowercase()
        if ((scheme != "http" && scheme != "https") ||
            host.isNullOrBlank() ||
            uri.rawUserInfo != null ||
            uri.rawQuery != null ||
            uri.rawFragment != null ||
            !uri.rawPath.isNullOrEmpty()
        ) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "非法 Origin 请求头: %s", rawOrigin)
        }
        return toParsedOrigin(scheme, host, uri.port)
    }

    private fun parseAllowlistEntry(rawOrigin: String?): ParsedOrigin? {
        if (rawOrigin.isNullOrBlank()) return null
        val trimmed = rawOrigin.trim()
        if (trimmed.contains("*")) return null
        val uri = runCatching { URI(trimmed) }.getOrNull() ?: return null
        val scheme = uri.scheme?.lowercase()?.takeIf { it == "http" || it == "https" } ?: return null
        val host = uri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
        return toParsedOrigin(scheme, host, uri.port)
    }

    private fun toParsedOrigin(scheme: String, host: String, explicitPort: Int): ParsedOrigin {
        val effectivePort = when {
            explicitPort > 0 -> explicitPort
            scheme == "https" -> 443
            else -> 80
        }
        val isDefaultPort = (scheme == "https" && effectivePort == 443) || (scheme == "http" && effectivePort == 80)
        val canonical = if (isDefaultPort) "$scheme://$host" else "$scheme://$host:$effectivePort"
        return ParsedOrigin(
            scheme = scheme,
            host = host,
            effectivePort = effectivePort,
            canonicalOrigin = canonical,
        )
    }

    /**
     * 解析 Base64URL 的 clientDataJSON（解析失败即 INVALID_PARAMETER）
     */
    private fun parseClientData(clientDataJsonBase64Url: String, phase: String) =
        try {
            collectedClientDataConverter.convert(clientDataJsonBase64Url)
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "passkey %s clientDataJSON 为空", phase)
        } catch (e: DataConversionException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "passkey %s clientDataJSON 无法解析: %s", phase, e.message)
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "passkey %s clientDataJSON 编码非法: %s", phase, e.message)
        }

    /**
     * 还原注册时落库的 attestedCredentialData（含 COSE 公钥），损坏即 fail-closed
     */
    private fun restoreAttestedCredentialData(publicKeyBase64: String): AttestedCredentialData =
        try {
            attestedCredentialDataConverter.convert(WebAuthnCodecs.base64UrlDecode(publicKeyBase64))
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证公钥材料损坏")
        } catch (e: Exception) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证公钥材料损坏: %s", e.message ?: e.javaClass.simpleName)
        }

    /**
     * webauthn4j 验证统一出口：DataConversionException（编码/CBOR/JSON 非法）→ INVALID_PARAMETER，
     * VerificationException（挑战/origin/rpIdHash/UP-UV/签名/计数器不过）→ VALIDATION_ERROR，
     * 两者都阻断后续签发
     */
    private fun <T> verifyOrThrow(phase: String, block: () -> T): T =
        try {
            block()
        } catch (e: DataConversionException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "passkey %s 数据无法解析: %s", phase, e.message)
        } catch (e: IllegalArgumentException) {
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "passkey %s 编码非法: %s", phase, e.message)
        } catch (e: VerificationException) {
            logger.info("Passkey {} verification rejected: {}", phase, e.message)
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "passkey %s 验证失败: %s", phase, e.message)
        }

    /**
     * 生成随机挑战（SecureRandom，256-bit，Base64URL 无填充）
     */
    private fun generateChallenge(): String {
        val bytes = ByteArray(32)
        challengeRandom.nextBytes(bytes)
        return WebAuthnCodecs.base64UrlEncode(bytes)
    }

    /**
     * 解析传输方式
     */
    private fun parseTransports(transports: String?): List<String> {
        return transports?.split(",")?.filter { it.isNotBlank() } ?: emptyList()
    }
}
