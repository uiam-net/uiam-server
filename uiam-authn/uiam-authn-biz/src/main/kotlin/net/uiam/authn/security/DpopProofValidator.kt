package net.uiam.authn.security

import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.RSASSAVerifier
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.RSAKey
import org.springframework.beans.factory.ObjectProvider
import org.springframework.data.redis.core.StringRedisTemplate
import org.springframework.stereotype.Component
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap

/**
 * RFC 9449 DPoP（Demonstrating Proof-of-Possession）证明校验器（ADR-6）。
 *
 * - 校验 `typ=dpop+jwt` 与公钥 `jwk` 签名；
 * - 校验 `htm`、`htu`、`iat`（±300s）与 Redis/本地 `jti` 防重放；
 * - 携带 `accessToken` 时强制校验 RFC 9449 §7.1 `ath`（SHA-256 Base64URL），不允许省略绕过；
 * - 要求绑定 `cnf.jkt` 时校验 JWK Thumbprint。
 */
@Component
open class DpopProofValidator(
    private val redisTemplateProvider: ObjectProvider<StringRedisTemplate>? = null
) {

    private val seenJtis = ConcurrentHashMap<String, Long>()

    open fun verifyProof(
        dpopHeader: String,
        httpMethod: String,
        httpUri: String,
        accessToken: String? = null,
        expectedJkt: String? = null
    ): String {
        val jws = runCatching { JWSObject.parse(dpopHeader.trim()) }.getOrElse {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的 DPoP JWT 格式")
        }
        val typ = jws.header.type?.type
        if (!"dpop+jwt".equals(typ, ignoreCase = true)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP header typ 必须为 dpop+jwt")
        }
        val jwk: JWK = jws.header.jwk
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP header 缺少公钥 jwk")

        val verified = runCatching {
            when (jwk) {
                is ECKey -> jws.verify(ECDSAVerifier(jwk))
                is RSAKey -> jws.verify(RSASSAVerifier(jwk))
                else -> false
            }
        }.getOrDefault(false)
        if (!verified) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP 签名校验失败")
        }

        val claims = jws.payload.toJSONObject()
        val htm = claims["htm"]?.toString()
        if (!httpMethod.equals(htm, ignoreCase = true)) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP htm 与请求方法不匹配")
        }
        val htu = claims["htu"]?.toString()?.substringBefore('?')
        val normalizedUri = httpUri.substringBefore('?')
        if (htu.isNullOrBlank() || htu != normalizedUri) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP htu 与请求 URI 不匹配")
        }
        val iat = (claims["iat"] as? Number)?.toLong()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP 缺少 iat")
        val nowSec = Instant.now().epochSecond
        if (kotlin.math.abs(nowSec - iat) > 300L) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP proof 已过期")
        }
        val jti = claims["jti"]?.toString()?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP 缺少 jti")
        val redis = runCatching { redisTemplateProvider?.ifAvailable }.getOrNull()
        if (redis != null) {
            val fresh = runCatching {
                redis.opsForValue().setIfAbsent("uiam:dpop:jti:$jti", "1", Duration.ofSeconds(300))
            }.getOrNull()
            if (fresh == false) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP jti 重放拒绝")
            }
        } else {
            seenJtis.entries.removeIf { it.value < nowSec - 300L }
            if (seenJtis.putIfAbsent(jti, nowSec) != null) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP jti 重放拒绝")
            }
        }

        if (!accessToken.isNullOrBlank()) {
            val ath = claims["ath"]?.toString()?.takeIf { it.isNotBlank() }
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP 缺少 ath 访问令牌哈希")
            val expectedAth = Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(accessToken.toByteArray(StandardCharsets.US_ASCII))
            )
            if (ath != expectedAth) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP ath 与 access_token 不匹配")
            }
        }

        val thumbprint = jwk.computeThumbprint().toString()
        if (!expectedJkt.isNullOrBlank() && expectedJkt != thumbprint) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "DPoP 公钥指纹 cnf.jkt 不匹配")
        }
        return thumbprint
    }
}
