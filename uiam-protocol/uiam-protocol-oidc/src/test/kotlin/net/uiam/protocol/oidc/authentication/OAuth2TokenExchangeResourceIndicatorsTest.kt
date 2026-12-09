package net.uiam.protocol.oidc.authentication

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test

/**
 * RFC 8707 resource indicators → token-exchange details 透传（UTIS v1 验收 follow-up A）。
 *
 * token-exchange 没有 authorize 存档的授权记录，customizer 的
 * `ResourceIndicators.fromAuthorization` 拿不到 `resource` 请求参数，换出的 JWT
 * aud 停留在 SAS 默认的 client_id——PEP 按 RFC 9728 resource URL 校验 aud 时
 * 全部 `invalid_token_audience` 拒掉。provider 需把请求的 `resource` 解析规范化后
 * 塞进 details，由 `JwtTokenCustomizer` 兜底消费。
 *
 * @author UIAM Team
 */
@DisplayName("OAuth2TokenExchangeAuthenticationProvider resource indicators")
class OAuth2TokenExchangeResourceIndicatorsTest {

    @Test
    fun `resource 集合规范化 - 小写 host 剥离默认端口去重保序`() {
        assertEquals(
            listOf("https://erp.example.com/mcp", "http://127.0.0.1:18381/mcp"),
            OAuth2TokenExchangeAuthenticationProvider.resolveRequestedResourceIndicators(
                setOf(
                    "HTTPS://ERP.Example.com/mcp",
                    "https://erp.example.com/mcp",
                    "http://127.0.0.1:18381/mcp"
                )
            )
        )
    }

    @Test
    fun `resource 全部非法或缺失 - 空表`() {
        assertTrue(
            OAuth2TokenExchangeAuthenticationProvider.resolveRequestedResourceIndicators(null).isEmpty()
        )
        assertTrue(
            OAuth2TokenExchangeAuthenticationProvider.resolveRequestedResourceIndicators(emptySet()).isEmpty()
        )
        assertTrue(
            OAuth2TokenExchangeAuthenticationProvider.resolveRequestedResourceIndicators(
                setOf("not a uri", "//no-scheme")
            ).isEmpty()
        )
    }
}
