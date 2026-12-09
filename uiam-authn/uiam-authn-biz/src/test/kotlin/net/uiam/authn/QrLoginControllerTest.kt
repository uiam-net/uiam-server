package net.uiam.authn

import jakarta.servlet.http.HttpServletRequest
import jakarta.validation.Validation
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.eq
import org.mockito.Mockito.any
import org.mockito.Mockito.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.security.core.Authentication
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.authn.controller.QrLoginController
import net.uiam.authn.domain.req.QrLoginSessionCreateReq
import net.uiam.authn.domain.resp.QrLoginSessionResp
import net.uiam.authn.service.QrLoginSessionService
import net.uiam.authn.support.QrClientIpResolver
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant

/**
 * QR 端点控制器单测（review R1 I1/M3）：
 * - 客户端 IP 统一经 QrClientIpResolver 可信代理感知解析（限流与审计同源）；
 * - confirm/deny 仅接受 JWT 登录态；
 * - create 请求体字段长度上限（@Size + @Valid 装配）。
 */
class QrLoginControllerTest {

    private val service: QrLoginSessionService = mock(QrLoginSessionService::class.java)
    private val controller = QrLoginController(
        qrLoginSessionService = service,
        clientIpResolver = QrClientIpResolver("10.0.0.0/8, 172.16.5.5"),
    )

    private fun request(remoteAddr: String, xff: String? = null): HttpServletRequest =
        mock(HttpServletRequest::class.java).apply {
            `when`(this.remoteAddr).thenReturn(remoteAddr)
            `when`(this.getHeader("X-Forwarded-For")).thenReturn(xff)
            `when`(this.getHeader("User-Agent")).thenReturn("UIAM-Mobile/1.0")
        }

    private fun scannerJwt(): Jwt = Jwt.withTokenValue("scanner-token")
        .header("alg", "RS256")
        .subject("alice")
        .claim("user_id", 501L)
        .claim("tenant_code", "crm-40101")
        .expiresAt(Instant.now().plusSeconds(600))
        .build()

    @Test
    fun `create passes resolver ip to service`() {
        val resp = QrLoginSessionResp(qrToken = "t", qrContent = "http://localhost:3003/qr-confirm#t=t", expiresIn = 120)
        `when`(
            service.create(any(QrLoginSessionCreateReq::class.java) ?: QrLoginSessionCreateReq(), anyString())
        ).thenReturn(resp)

        val out = controller.createSession(
            QrLoginSessionCreateReq(tenantCode = "crm-40101"),
            request(remoteAddr = "172.16.5.5", xff = "203.0.113.55, 172.16.5.5"),
        )

        assertEquals(resp, out)
        val ipCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(service).create(
            any(QrLoginSessionCreateReq::class.java) ?: QrLoginSessionCreateReq(),
            ipCaptor.capture() ?: ""
        )
        assertEquals("203.0.113.55", ipCaptor.value, "可信代理链内取 XFF 最右非可信地址")
    }

    @Test
    fun `confirm uses resolver ip and rejects non-jwt authentication`() {
        `when`(
            service.confirm(anyString(), any(Jwt::class.java) ?: scannerJwt(), anyString(), anyString())
        ).thenReturn(QrLoginSessionResp(qrToken = "t", qrContent = "c", expiresIn = 30, status = "CONFIRMED"))

        val jwtAuth = JwtAuthenticationToken(scannerJwt())
        controller.confirmSession("qr-token", jwtAuth, request(remoteAddr = "198.51.100.1", xff = "1.2.3.4"))

        val ipCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(service).confirm(
            eq("qr-token") ?: "",
            any(Jwt::class.java) ?: scannerJwt(),
            ipCaptor.capture() ?: "",
            anyString()
        )
        assertEquals("198.51.100.1", ipCaptor.value, "非可信 remoteAddr 忽略伪造 XFF")

        // 非 JWT 登录态（如 Personal API Key 的 Authentication）拒绝
        val nonJwtAuth = mock(Authentication::class.java)
        assertThrows<ProblemException> {
            controller.confirmSession("qr-token", nonJwtAuth, request("198.51.100.1"))
        }
    }

    @Test
    fun `create req fields enforce size limits`() {
        val validator = Validation.buildDefaultValidatorFactory().validator

        assertTrue(validator.validate(QrLoginSessionCreateReq(tenantCode = "x".repeat(65))).isNotEmpty())
        assertTrue(validator.validate(QrLoginSessionCreateReq(appName = "x".repeat(129))).isNotEmpty())
        assertTrue(validator.validate(QrLoginSessionCreateReq(tenantCode = "x".repeat(64), appName = "x".repeat(128)))
            .isEmpty(), "边界长度内应通过")
        assertTrue(validator.validate(QrLoginSessionCreateReq()).isEmpty(), "可选字段为空应通过")
    }
}
