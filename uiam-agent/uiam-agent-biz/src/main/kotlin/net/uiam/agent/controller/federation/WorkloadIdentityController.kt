package net.uiam.agent.controller.federation

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.jwk.source.JWKSourceBuilder
import com.nimbusds.jose.proc.JWSVerificationKeySelector
import com.nimbusds.jose.proc.SecurityContext
import com.nimbusds.jwt.SignedJWT
import com.nimbusds.jwt.proc.DefaultJWTProcessor
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import org.springframework.beans.factory.ObjectProvider
import org.springframework.beans.factory.annotation.Value
import org.springframework.security.oauth2.jwt.JwtClaimsSet
import org.springframework.security.oauth2.jwt.JwtEncoder
import org.springframework.security.oauth2.jwt.JwtEncoderParameters
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.security.McpSecurityProperties
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.net.URI
import java.time.Instant

data class WorkloadTokenExchangeReq(
    @field:NotBlank
    val subjectToken: String = "",
    @field:NotBlank
    val agentCode: String = "",
    @field:NotBlank
    val tenantCode: String = "",
    val grantType: String = "urn:ietf:params:oauth:grant-type:token-exchange",
    val audience: String? = null
)

data class WorkloadTokenExchangeResp(
    val accessToken: String,
    val tokenType: String = "Bearer",
    val expiresIn: Long = 900L,
    val agentId: String,
    val agentCode: String,
    val autonomyLevel: String,
    val workloadSubject: String,
    val workloadIssuer: String
)

/**
 * Workload Identity 联邦换票端点（K8s ServiceAccount / SPIFFE OIDC JWT → UIAM Agent 凭证，ADR-6）。
 *
 * Fail-closed 生产安全契约：
 * - 必须配置 `uiam.workload.allowed-issuers`（未配置一律拒绝）；
 * - 默认强制通过 `uiam.workload.jwks-uris` 进行远程 JWKS 验签（`uiam.workload.require-jwks=true`）；
 * - 校验 `aud`（`uiam.workload.expected-audience`，默认 `uiam`）与外部 `sub` 到目标 Agent 的绑定关系；
 * - 签发包含 `aud` + `membership_id` + `client_id` 的标准 RS256 UIAM JWT，端到端兼容 `SecurityConfig` 与 `McpAccessGuard`。
 */
@RestController
@Tag(name = "Workload Identity Federation", description = "K8s/SPIFFE 工作负载身份联邦换取 UIAM Agent 令牌")
class WorkloadIdentityController(
    private val tenantRepository: TenantRepository,
    private val agentIdentityRepository: AgentIdentityRepository,
    @Value("\${uiam.workload.allowed-issuers:}")
    private val allowedIssuersRaw: String = "",
    @Value("\${uiam.workload.jwks-uris:}")
    private val jwksUrisRaw: String = "",
    private val jwtEncoderProvider: ObjectProvider<JwtEncoder>? = null,
    @Value("\${uiam.workload.expected-audience:uiam}")
    private val expectedAudience: String = "uiam",
    @Value("\${uiam.workload.require-jwks:true}")
    private val requireJwks: Boolean = true,
    private val mcpSecurityPropertiesProvider: ObjectProvider<McpSecurityProperties>? = null,
    @Value("\${uiam.oauth2.issuer-url:http://localhost:8081}")
    private val issuerUrl: String = "http://localhost:8081"
) {
    private val allowedIssuers: Set<String> by lazy {
        allowedIssuersRaw.split(",").map { it.trim() }.filter { it.isNotEmpty() }.toSet()
    }

    private val jwksUrisByIssuer: Map<String, String> by lazy {
        jwksUrisRaw.split(",")
            .map { it.trim() }
            .filter { it.contains("=") }
            .associate { entry ->
                val idx = entry.indexOf('=')
                entry.substring(0, idx).trim() to entry.substring(idx + 1).trim()
            }
    }

    @PostMapping("/oauth2/workload-token")
    @Operation(summary = "用 K8s/SPIFFE OIDC JWT 换取 Agent 短期凭证")
    fun exchangeWorkloadToken(@Valid @RequestBody req: WorkloadTokenExchangeReq): WorkloadTokenExchangeResp {
        val jwt = runCatching { SignedJWT.parse(req.subjectToken.trim()) }.getOrElse {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的 Workload OIDC JWT")
        }
        val claims = jwt.jwtClaimsSet
        val sub = claims.subject?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Workload JWT 缺少 sub")
        val iss = claims.issuer?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Workload JWT 缺少 iss")
        val exp = claims.expirationTime?.toInstant()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Workload JWT 缺少 exp")
        if (exp.isBefore(Instant.now())) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "Workload JWT 已过期")
        }
        if (allowedIssuers.isEmpty() || iss !in allowedIssuers) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "未授权的 Workload Issuer: $iss")
        }
        if (expectedAudience.isNotBlank()) {
            val aud = claims.audience ?: emptyList()
            if (expectedAudience !in aud) {
                throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "Workload JWT aud 不匹配")
            }
        }
        val jwksUri = jwksUrisByIssuer[iss]
        if (jwksUri != null) {
            verifyWithRemoteJwks(jwt, jwksUri)
        } else if (requireJwks) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "Workload Issuer 未配置 JWKS 验签地址: $iss")
        }

        val tenant = tenantRepository.findTenantByCode(req.tenantCode.trim())
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在: ${req.tenantCode}")
        val tenantId = tenant.id ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户 ID 缺失")
        val agent = agentIdentityRepository.findByAgentCode(tenantId, req.agentCode.trim())
            ?: throwError(ErrorCodeEnum.AGENT_NOT_FOUND, "数字员工不存在: ${req.agentCode}")
        if (agent.lifecycleStatus != AgentIdentityEntity.LIFECYCLE_ACTIVE) {
            throwError(ErrorCodeEnum.AGENT_AIC_STATUS_INVALID, "数字员工状态不可换票: ${agent.lifecycleStatus}")
        }

        // Fail-closed sub → Agent 绑定校验：外部工作负载 sub 必须匹配 externalAgentId、agentCode 或 SPIFFE/K8s 后缀 :agentCode
        val agentCode = agent.agentCode ?: req.agentCode.trim()
        val expectedExternalId = agent.externalAgentId?.takeIf { it.isNotBlank() }
        val subjectBound = if (expectedExternalId != null) {
            sub == expectedExternalId
        } else {
            sub == agentCode || sub == agent.uuid || sub.endsWith(":$agentCode") || sub.endsWith("/$agentCode")
        }
        if (!subjectBound) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "Workload sub 未绑定目标数字员工: $agentCode")
        }

        val now = Instant.now()
        val expiresIn = (agent.maxTokenTtlOverride?.toLong() ?: 900L).coerceIn(60L, 3600L)
        val autonomy = agent.autonomyLevel ?: "L1_SUPERVISED"
        val clientId = agent.applicationId?.let(agentIdentityRepository::findClientIdByApplicationId) ?: agentCode
        val resourceIndicator = runCatching { mcpSecurityPropertiesProvider?.ifAvailable?.resourceIndicator }
            .getOrNull()?.takeIf { it.isNotBlank() } ?: "uiam-mcp"
        val targetAudience = req.audience?.trim()?.takeIf { it.isNotEmpty() } ?: resourceIndicator
        val normalizedIssuer = issuerUrl.trimEnd('/')
        val tokenValue = runCatching { jwtEncoderProvider?.ifAvailable }.getOrNull()?.let { encoder ->
            val claimsBuilder = JwtClaimsSet.builder()
                .issuer(normalizedIssuer)
                .subject(clientId)
                .audience(listOf(targetAudience))
                .id(UuidUtils.generateV7())
                .issuedAt(now)
                .expiresAt(now.plusSeconds(expiresIn))
                .claim("principal_type", "agent")
                .claim("agent_id", agent.uuid ?: "")
                .claim("client_id", clientId)
                .claim("tenant_id", tenantId.toString())
                .claim("tenant_code", req.tenantCode.trim())
                .claim("space_id", (agent.spaceId ?: 0L).toString())
                .claim("autonomy_level", autonomy)
                .claim("delegation_mode", "autonomous")
                .claim("workload_sub", sub)
                .claim("workload_iss", iss)
            val saMembershipId = agent.applicationId?.let(agentIdentityRepository::findServiceAccountMembershipIdByApplicationId)
            saMembershipId?.let { claimsBuilder.claim("membership_id", it.toString()) }
            encoder.encode(JwtEncoderParameters.from(claimsBuilder.build())).tokenValue
        } ?: "wkld_${UuidUtils.generateV7()}"

        return WorkloadTokenExchangeResp(
            accessToken = tokenValue,
            tokenType = "Bearer",
            expiresIn = expiresIn,
            agentId = agent.uuid ?: "",
            agentCode = agentCode,
            autonomyLevel = autonomy,
            workloadSubject = sub,
            workloadIssuer = iss
        )
    }

    private fun verifyWithRemoteJwks(jwt: SignedJWT, jwksUri: String) {
        val verified = runCatching {
            val jwkSource = JWKSourceBuilder.create<SecurityContext>(URI.create(jwksUri).toURL()).build()
            val processor = DefaultJWTProcessor<SecurityContext>()
            val alg = jwt.header.algorithm as? JWSAlgorithm ?: JWSAlgorithm.RS256
            processor.jwsKeySelector = JWSVerificationKeySelector(alg, jwkSource)
            processor.process(jwt, null)
            true
        }.getOrDefault(false)
        if (!verified) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "Workload JWT 远程 JWKS 验签失败")
        }
    }
}
