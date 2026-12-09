package net.uiam.authn.domain.enums

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

/**
 * AppProtocol 枚举契约：应用侧协议词表（注意与认证源侧 ProtocolTypeEnum 是两套体系）。
 *
 * @author UIAM Team
 */
class AppProtocolTest {

    @Test
    fun `fromCode 大小写不敏感且未知返回 null`() {
        assertEquals(AppProtocol.OIDC, AppProtocol.fromCode("oidc"))
        assertEquals(AppProtocol.HEADER, AppProtocol.fromCode("HEADER"))
        assertNull(AppProtocol.fromCode("nope"))
    }

    @Test
    fun `全部 code 唯一`() {
        assertEquals(AppProtocol.entries.map { it.code }.toSet().size, AppProtocol.entries.size)
    }
}
