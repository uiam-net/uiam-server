package net.uiam.protocol.header

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.header.provider.HeaderProtocolProvider
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/**
 * HeaderProtocolProvider 自洽测试（app-protocol-adapter task-7 硬裁定）。
 *
 * Header 是 OIDC IdP 的消费形态，不注册新 protocol type；该 Provider 仅满足模块自洽，
 * 不得作为 Spring bean 进入 ProtocolRegistry——其 getProtocolTypeEnum() 为 OIDC，
 * 一旦被收集注册会覆盖 OidcProtocolProvider（ProtocolRegistry.register 按 enum 覆盖写）。
 * 本测试通过直接实例化证明：supports()=false、initialize/destroy 为无副作用空实现。
 */
class HeaderProtocolProviderTest {

    @Test
    fun `supports returns false - header is not a registered protocol`() {
        val provider = HeaderProtocolProvider()
        val authentication = UsernamePasswordAuthenticationToken.unauthenticated("user", "password")

        assertFalse(provider.supports(authentication))
    }

    @Test
    fun `initialize and destroy are safe no-ops`() {
        val provider = HeaderProtocolProvider()

        // 不抛异常即为空实现
        provider.initialize()
        provider.destroy()
    }

    @Test
    fun `protocol type is OIDC - reason it must never enter ProtocolRegistry`() {
        val provider = HeaderProtocolProvider()

        assertEquals(ProtocolTypeEnum.OIDC, provider.getProtocolTypeEnum())
    }
}
