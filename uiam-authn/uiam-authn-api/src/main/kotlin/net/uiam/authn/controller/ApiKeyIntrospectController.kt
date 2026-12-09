package net.uiam.authn.controller

import jakarta.validation.Valid
import org.springframework.beans.factory.annotation.Value
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.dto.ApiKeyIntrospectResp
import net.uiam.authn.domain.dto.IntrospectApiKeyReq
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * API Key 内省端点
 *
 * 供租户的第三方服务验证 SK 有效性（RFC 7662 风格）。返回结果可本地缓存，建议 TTL 5 分钟。
 *
 * 调用方认证（对齐 RFC 7662 §2.1 的 client 认证要求）：
 * - 配置 `uiam.api-key.introspect-token`（非空）后，调用方必须携带等值的
 *   `X-Introspect-Token` 请求头，否则 401；比较为恒定时间，防时序泄露。
 * - 未配置（默认空）时端点开放，仅适用于开发/内网环境——生产必须配置。
 *
 * 本端点已加入 TenantResolverFilter 的排除清单（sk- 本身即携带归属信息，
 * 无需再从域名/Header 解析租户）。
 *
 * @author UIAM Team
 */
@RestController
@RequestMapping("/v1/api-keys/introspect")
class ApiKeyIntrospectController(
    private val personalApiKeyService: IPersonalApiKeyService,
    @Value("\${uiam.api-key.introspect-token:}")
    private val introspectToken: String
) {

    @PostMapping
    fun introspect(
        @RequestHeader(value = "X-Introspect-Token", required = false) callerToken: String?,
        @RequestBody @Valid req: IntrospectApiKeyReq
    ): ApiKeyIntrospectResp {
        if (introspectToken.isNotBlank()) {
            val provided = callerToken ?: ""
            val matches = MessageDigest.isEqual(
                introspectToken.toByteArray(StandardCharsets.UTF_8),
                provided.toByteArray(StandardCharsets.UTF_8)
            )
            if (!matches) {
                throwError(ErrorCodeEnum.TOKEN_INVALID, "Introspect caller authentication failed")
            }
        }
        return personalApiKeyService.introspectApiKey(req.apiKey)
    }
}
