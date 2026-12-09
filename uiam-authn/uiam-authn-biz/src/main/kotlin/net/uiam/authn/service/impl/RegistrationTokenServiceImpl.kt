package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.entity.RegistrationTokenEntity
import net.uiam.authn.domain.req.RegistrationTokenIssueReq
import net.uiam.authn.domain.resp.RegistrationTokenResp
import net.uiam.authn.domain.resp.RegistrationTokenSecretResp
import net.uiam.authn.repository.RegistrationTokenRepository
import net.uiam.authn.service.IRegistrationTokenService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.security.MessageDigest
import java.security.SecureRandom
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneOffset
import java.util.Base64

/**
 * RFC 7591 初始访问令牌服务实现（S091）
 *
 * 明文令牌 `rt-` 前缀 + 32 字节 SecureRandom（base64url，约 256 bit 熵），前缀便于
 * 日志/密钥扫描器识别（同 cs-/sk- 惯例）；落库只存 SHA-256 哈希。消费为守卫式
 * 原子 UPDATE（[RegistrationTokenRepository.consume]），并发耗尽返回 false。
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class RegistrationTokenServiceImpl(
    private val repository: RegistrationTokenRepository,
    @Value("\${uiam.authn.registration-token.default-ttl-hours:24}")
    private val defaultTtlHours: Long = 24,
    @Value("\${uiam.authn.registration-token.default-max-uses:10}")
    private val defaultMaxUses: Int = 10
) : IRegistrationTokenService {

    private val log = LoggerFactory.getLogger(RegistrationTokenServiceImpl::class.java)

    private val secureRandom = SecureRandom()

    override fun issue(tenantId: String, request: RegistrationTokenIssueReq): RegistrationTokenSecretResp {
        val ownerTenant = tenantId.toLongOrNull()
            ?: throw IllegalArgumentException("租户ID格式错误")

        val maxUses = request.maxUses ?: defaultMaxUses
        if (maxUses == 0 || maxUses < -1) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "max_uses 必须为正数或 -1（不限）")
        }
        val ttlHours = request.ttlHours?.toLong() ?: defaultTtlHours
        if (ttlHours <= 0) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "ttl_hours 必须为正数")
        }

        val rawToken = generateToken()
        val now = Instant.now().atOffset(ZoneOffset.UTC)
        val entity = RegistrationTokenEntity(
            tenantId = ownerTenant,
            name = request.name,
            tokenHash = sha256Hex(rawToken),
            allowedScopes = request.allowedScopes.takeIf { it.isNotEmpty() }?.let { toJsonArray(it) },
            status = 1,
            maxUses = maxUses,
            useCount = 0,
            expiresAt = now.plus(Duration.ofHours(ttlHours)),
            createdAt = now,
            updatedAt = now
        )
        repository.insert(entity)

        log.info("Issued registration token: tenantId={}, name={}, maxUses={}, ttlHours={}", ownerTenant, request.name, maxUses, ttlHours)

        return RegistrationTokenSecretResp(
            id = entity.uuid,
            internalId = entity.id,
            name = entity.name,
            token = rawToken,
            maxUses = maxUses,
            allowedScopes = request.allowedScopes,
            expiresAt = entity.expiresAt ?: now,
            createdAt = entity.createdAt ?: now
        )
    }

    override fun list(tenantId: String): List<RegistrationTokenResp> {
        val ownerTenant = tenantId.toLongOrNull() ?: return emptyList()
        return repository.listByTenant(ownerTenant).map { it.toResp() }
    }

    override fun revoke(tenantId: String, uuid: String): Boolean {
        val ownerTenant = tenantId.toLongOrNull() ?: return false
        val revoked = repository.revoke(ownerTenant, uuid, Instant.now().atOffset(ZoneOffset.UTC)) > 0
        if (revoked) {
            log.info("Revoked registration token: tenantId={}, uuid={}", ownerTenant, uuid)
        }
        return revoked
    }

    override fun peekForRegistration(presentedToken: String): IRegistrationTokenService.RegistrationTokenConsume {
        if (!presentedToken.startsWith(TOKEN_PREFIX)) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "注册令牌无效")
        }
        val tokenHash = sha256Hex(presentedToken)
        val entity = repository.findByTokenHash(tokenHash)
            ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "注册令牌无效")

        val now = Instant.now().atOffset(ZoneOffset.UTC)
        if (entity.status != 1) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "注册令牌已吊销")
        }
        if (entity.expiresAt?.isBefore(now) == true) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "注册令牌已过期")
        }
        if (entity.maxUses != -1 && entity.useCount >= entity.maxUses) {
            throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "注册令牌已达使用上限")
        }

        val tokenUuid = entity.uuid ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "注册令牌UUID为空")
        return IRegistrationTokenService.RegistrationTokenConsume(
            tenantId = entity.tenantId ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "注册令牌缺少租户归属"),
            tokenUuid = tokenUuid,
            allowedScopes = parseScopes(entity.allowedScopes)
        )
    }

    override fun consumeRegistration(tokenUuid: String): Boolean {
        val consumed = repository.consume(tokenUuid, Instant.now().atOffset(ZoneOffset.UTC))
        if (consumed) {
            log.info("Registration token consumed: uuid={}", tokenUuid)
        }
        return consumed
    }

    /** 解析 scope 白名单 JSON；NULL=使用平台默认集（协议层决定），解析失败同 NULL */
    private fun parseScopes(json: String?): List<String>? {
        if (json.isNullOrBlank()) return null
        return runCatching { JacksonUtils.parseList(json, String::class.java) }.getOrNull()
    }

    private fun toJsonArray(list: List<String>): String = JacksonUtils.convertJsonStr(list) ?: "[]"

    private fun generateToken(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return TOKEN_PREFIX + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    private fun RegistrationTokenEntity.toResp(): RegistrationTokenResp {
        return RegistrationTokenResp(
            id = uuid,
            internalId = id,
            name = name,
            status = if (status == 1) "ACTIVE" else "REVOKED",
            maxUses = maxUses,
            useCount = useCount,
            allowedScopes = parseScopes(allowedScopes) ?: emptyList(),
            expiresAt = expiresAt ?: OffsetDateTime.now(),
            createdAt = createdAt ?: OffsetDateTime.now()
        )
    }

    companion object {
        const val TOKEN_PREFIX = "rt-"

        /** SHA-256 十六进制小写——令牌唯一落库形态 */
        fun sha256Hex(value: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
            return digest.joinToString("") { "%02x".format(it) }
        }
    }
}
