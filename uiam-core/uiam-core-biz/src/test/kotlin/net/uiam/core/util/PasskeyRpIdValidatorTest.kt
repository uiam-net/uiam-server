package net.uiam.core.util

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.springframework.mock.web.MockHttpServletRequest
import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * Passkey RP-ID 域名铁律校验（task-5，human-oidc-login spec §7）。
 *
 * 覆盖：
 * - `host == rpId || host.endsWith("." + rpId)` 关系判定（相等/子域放行，无关域名拒绝）；
 * - 空值跳过（调用方在非 HTTP 上下文自行决定）；
 * - 保存路径：有请求上下文时对请求 host 硬校验，无请求上下文（种子/内部初始化）跳过。
 */
class PasskeyRpIdValidatorTest {

    @AfterEach
    fun tearDown() {
        RequestContextHolder.resetRequestAttributes()
    }

    // ---------- validateRpIdMatchesHost ----------

    @Test
    fun `validate accepts host equal to rpId`() {
        assertDoesNotThrow { validateRpIdMatchesHost("example.com", "example.com") }
    }

    @Test
    fun `validate accepts host being subdomain of rpId`() {
        assertDoesNotThrow { validateRpIdMatchesHost("example.com", "auth.example.com") }
    }

    @Test
    fun `validate rejects unrelated host`() {
        assertThrows<ProblemException> { validateRpIdMatchesHost("accounts.example.com", "auth.example.com") }
    }

    @Test
    fun `validate rejects host that only contains rpId as infix not suffix label`() {
        // "evilexample.com" 不是 "example.com" 的可注册域后缀（非 label 边界）
        assertThrows<ProblemException> { validateRpIdMatchesHost("example.com", "evilexample.com") }
    }

    @Test
    fun `validate skips blank rpId or host`() {
        assertDoesNotThrow { validateRpIdMatchesHost(null, "example.com") }
        assertDoesNotThrow { validateRpIdMatchesHost("example.com", null) }
        assertDoesNotThrow { validateRpIdMatchesHost("", "") }
    }

    // ---------- validatePasskeyRpIdOnSave（保存路径） ----------

    @Test
    fun `save path rejects rpId not matching current request host`() {
        val request = MockHttpServletRequest()
        request.setServerName("auth.example.com")
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(request))

        assertThrows<ProblemException> { validatePasskeyRpIdOnSave("other.example.com") }
    }

    @Test
    fun `save path accepts rpId matching current request host`() {
        val request = MockHttpServletRequest()
        request.setServerName("auth.example.com")
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(request))

        assertDoesNotThrow { validatePasskeyRpIdOnSave("example.com") }
    }

    @Test
    fun `save path skips when no request context or blank rpId`() {
        RequestContextHolder.resetRequestAttributes()
        // 种子数据/SystemInitService 等内部初始化无 HTTP 上下文：跳过，运行期由 assertion options 兜底
        assertDoesNotThrow { validatePasskeyRpIdOnSave("other.example.com") }

        val request = MockHttpServletRequest()
        request.setServerName("auth.example.com")
        RequestContextHolder.setRequestAttributes(ServletRequestAttributes(request))
        assertDoesNotThrow { validatePasskeyRpIdOnSave(null) }
    }
}
