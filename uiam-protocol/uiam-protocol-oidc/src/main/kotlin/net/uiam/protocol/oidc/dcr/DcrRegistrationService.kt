package net.uiam.protocol.oidc.dcr

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IRegistrationTokenService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.protocol.oidc.config.OAuth2Properties
import java.security.SecureRandom
import java.time.Instant
import java.util.Base64

/**
 * RFC 7591 动态客户端注册服务（S091，双轨信任模型）
 *
 * - IAT 轨：`Authorization: Bearer rt-…` → [IRegistrationTokenService.consumeForRegistration]
 *   校验并守卫式消费 → 应用归属令牌租户，scope ⊆ 令牌白名单；
 * - 开放轨：匿名请求 → 部署级开关（默认关）→ 强制公共客户端（none + 授权码 grants，
 *   PKCE 由 093 的 per-client 列兜底强制）→ scope 收紧到配置白名单 → 归属配置租户。
 *
 * 应用落库复用 [IApplicationAdminService.createDynamicApplication]——动态 client 与手工
 * 应用同权同责（状态过滤/introspect/revoke 全链路一致）。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Service
open class DcrRegistrationService(
    private val validator: DcrMetadataValidator,
    private val registrationTokenService: IRegistrationTokenService,
    private val applicationAdminService: IApplicationAdminService,
    private val tenantService: ITenantBaseService,
    private val oauth2Properties: OAuth2Properties
) {

    private val log = LoggerFactory.getLogger(DcrRegistrationService::class.java)

    private val secureRandom = SecureRandom()

    fun register(request: DcrRegistrationReq, presentedToken: String?): DcrClientRegistrationResp {
        return if (presentedToken != null) registerWithToken(request, presentedToken) else registerOpen(request)
    }

    private fun registerWithToken(request: DcrRegistrationReq, presentedToken: String): DcrClientRegistrationResp {
        // 只读校验（不烧额度）→ metadata 校验 → 守卫式原子消费 → 落库：
        // 集成方反复修正 metadata 不应被扣使用次数，额度只在真正产出 client 时扣减
        val peeked = registrationTokenService.peekForRegistration(presentedToken)
        val allowedScopes = peeked.allowedScopes?.toSet() ?: DEFAULT_SCOPE_SET
        val metadata = validator.validate(request, allowedScopes)
        if (!registrationTokenService.consumeRegistration(peeked.tokenUuid)) {
            throw DcrMetadataException(
                "invalid_token",
                "注册令牌已达使用上限",
                org.springframework.http.HttpStatus.UNAUTHORIZED
            )
        }

        log.info(
            "DCR via registration token: tenantId={}, tokenUuid={}, client={}",
            peeked.tenantId, peeked.tokenUuid, metadata.clientName
        )
        return createApplication(peeked.tenantId, metadata, SOURCE_DYNAMIC, peeked.tokenUuid)
    }

    private fun registerOpen(request: DcrRegistrationReq): DcrClientRegistrationResp {
        val dcr = oauth2Properties.dcr
        if (!dcr.openRegistrationEnabled) {
            throw DcrMetadataException(
                "invalid_token",
                "本部署未开放动态注册，请携带注册令牌（RFC 7591 初始访问令牌，管理端 /admv1/registration-tokens 签发）",
                org.springframework.http.HttpStatus.UNAUTHORIZED
            )
        }
        val tenantCode = dcr.openRegistrationTenantCode
            ?: throw DcrMetadataException(
                "invalid_client_metadata",
                "开放注册未配置目标租户（uiam.oauth2.dcr.open-registration-tenant-code）",
                org.springframework.http.HttpStatus.BAD_REQUEST
            )
        val tenant = tenantService.getByCode(tenantCode)
            ?: throw DcrMetadataException(
                "invalid_client_metadata",
                "开放注册租户配置错误（租户不存在: $tenantCode）",
                org.springframework.http.HttpStatus.BAD_REQUEST
            )
        val internalTenantId = tenant.internalId
            ?: throw DcrMetadataException(
                "invalid_client_metadata",
                "开放注册租户缺少内部标识",
                org.springframework.http.HttpStatus.BAD_REQUEST
            )

        // 开放轨强制公共客户端：认证方式一律 none（校验器随后强制 redirect_uris 白名单）
        val publicRequest = request.copy(tokenEndpointAuthMethod = "none")
        val metadata = validator.validate(publicRequest, dcr.openRegistrationAllowedScopes.toSet())

        log.info("DCR via open registration: tenantCode={}, client={}", tenantCode, metadata.clientName)
        return createApplication(internalTenantId, metadata, SOURCE_DYNAMIC_OPEN, null)
    }

    private fun createApplication(
        tenantId: Long,
        metadata: DcrValidatedMetadata,
        registrationSource: String,
        registrationTokenUuid: String?
    ): DcrClientRegistrationResp {
        val clientId = generateClientId()
        val createRequest = ApplicationCreateReq(
            code = clientId,
            name = metadata.clientName ?: clientId,
            description = "RFC 7591 动态注册（$registrationSource）",
            appType = if (metadata.isPublicClient) "NATIVE" else "WEB",
            redirectUris = metadata.redirectUris,
            grantTypes = metadata.grantTypes,
            scopes = metadata.scopes,
            tokenEndpointAuthMethod = metadata.tokenEndpointAuthMethod,
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null
        )
        val secret = applicationAdminService.createDynamicApplication(
            tenantId.toString(), createRequest, registrationSource, registrationTokenUuid
        )

        return DcrClientRegistrationResp(
            clientId = clientId,
            clientSecret = secret.clientSecret,
            clientSecretExpiresAt = 0,
            clientIdIssuedAt = Instant.now().epochSecond,
            clientName = metadata.clientName,
            redirectUris = metadata.redirectUris,
            grantTypes = metadata.grantTypes,
            tokenEndpointAuthMethod = metadata.tokenEndpointAuthMethod,
            scope = metadata.scopes.joinToString(" ")
        )
    }

    /** `dc-` 前缀 + 24 位小写字母数字（SecureRandom，~142 bit 熵）；前缀满足应用编码 `^[a-z0-9-]+$` */
    private fun generateClientId(): String {
        val alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
        val suffix = (1..24).map { alphabet[secureRandom.nextInt(alphabet.length)] }.joinToString("")
        return "dc-$suffix"
    }

    companion object {
        const val SOURCE_DYNAMIC = "dynamic"
        const val SOURCE_DYNAMIC_OPEN = "dynamic-open"
        val DEFAULT_SCOPE_SET = setOf("openid", "profile", "email", "offline_access")
    }
}
