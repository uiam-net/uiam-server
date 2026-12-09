package net.uiam.authn.controller

import jakarta.servlet.http.HttpServletRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.domain.req.LogoutAllReq
import net.uiam.authn.domain.resp.LoginResp
import net.uiam.authn.domain.resp.TokenRevocationResp
import net.uiam.authn.domain.resp.UserInfo
import net.uiam.authn.service.IIdentityLoginService
import net.uiam.authn.service.IMfaService
import net.uiam.authn.service.ISessionManagementService
import net.uiam.authn.service.ITokenRevocationService
import net.uiam.authn.service.ITokenService
import net.uiam.authn.service.IUserSessionService
import net.uiam.authn.service.MfaPendingTokenService
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.service.identity.IMembershipBaseService

class AuthControllerUuidContractTest {

    @Test
    fun `login should resolve membership uuid before creating session`() {
        val identityLoginService = mock(IIdentityLoginService::class.java)
        val tokenService = mock(ITokenService::class.java)
        val sessionManagementService = mock(ISessionManagementService::class.java)
        val tokenRevocationService = mock(ITokenRevocationService::class.java)
        val userSessionService = mock(IUserSessionService::class.java)
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val mfaService = mock(IMfaService::class.java)
        val mfaPendingTokenService = mock(MfaPendingTokenService::class.java)
        val httpRequest = mock(HttpServletRequest::class.java)
        val controller = AuthController(
            identityLoginService = identityLoginService,
            tokenService = tokenService,
            sessionManagementService = sessionManagementService,
            tokenRevocationService = tokenRevocationService,
            userSessionService = userSessionService,
            membershipBaseService = membershipBaseService,
            mfaService = mfaService,
            mfaPendingTokenService = mfaPendingTokenService,
            tenantSwitchService = org.mockito.Mockito.mock(net.uiam.authn.service.impl.TenantSwitchService::class.java),
            permissionContext = org.mockito.Mockito.mock(net.uiam.authz.security.PermissionContext::class.java),
            loginSecurityProperties = net.uiam.authn.config.LoginSecurityProperties()
        )

        val membershipUuid = "01972c34-7f9e-7a58-a887-111111111111"
        `when`(
            identityLoginService.login(
                IdentityLoginReq(identifier = "alice", password = "secret123")
            )
        ).thenReturn(
            LoginResp(
                accessToken = "uuid-first-access-token",
                expiresIn = 7200,
                user = UserInfo(
                    userId = membershipUuid,
                    username = "alice",
                    nickname = null,
                    email = null,
                    phone = null,
                    avatar = null,
                    tenantId = "01972c34-7f9e-7a58-a887-222222222222",
                    tenantCode = "tenant-a",
                    tenantName = "Tenant A",
                    spaceId = "01972c34-7f9e-7a58-a887-333333333333"
                )
            )
        )
        `when`(membershipBaseService.getByUuid(membershipUuid)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 101L,
                tenantId = "01972c34-7f9e-7a58-a887-222222222222",
                internalTenantId = 202L,
                spaceId = "01972c34-7f9e-7a58-a887-333333333333",
                internalSpaceId = 303L,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )
        `when`(httpRequest.getHeader("User-Agent")).thenReturn("JUnit")
        `when`(httpRequest.getHeader("X-Forwarded-For")).thenReturn(null)
        `when`(httpRequest.getHeader("Proxy-Client-IP")).thenReturn(null)
        `when`(httpRequest.getHeader("WL-Proxy-Client-IP")).thenReturn(null)
        `when`(httpRequest.getHeader("HTTP_CLIENT_IP")).thenReturn(null)
        `when`(httpRequest.getHeader("HTTP_X_FORWARDED_FOR")).thenReturn(null)
        `when`(httpRequest.remoteAddr).thenReturn("127.0.0.1")

        controller.login(
            IdentityLoginReq(identifier = "alice", password = "secret123"),
            httpRequest
        )

        verify(membershipBaseService).getByUuid(membershipUuid)
    }

    @Test
    fun `logout all should resolve request user uuid to internal id`() {
        val identityLoginService = mock(IIdentityLoginService::class.java)
        val tokenService = mock(ITokenService::class.java)
        val sessionManagementService = mock(ISessionManagementService::class.java)
        val tokenRevocationService = mock(ITokenRevocationService::class.java)
        val userSessionService = mock(IUserSessionService::class.java)
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val mfaService = mock(IMfaService::class.java)
        val mfaPendingTokenService = mock(MfaPendingTokenService::class.java)
        val permissionContext = org.mockito.Mockito.mock(net.uiam.authz.security.PermissionContext::class.java)
        // 全端踢出他人需要超级管理员：调用方 JWT 携带 user_id=501，stub 为超管
        val permissionContextStubber = org.mockito.Mockito.doReturn(true)
            .`when`(permissionContext).isUserSuperAdmin(org.mockito.ArgumentMatchers.anyString())
        val controller = AuthController(
            identityLoginService = identityLoginService,
            tokenService = tokenService,
            sessionManagementService = sessionManagementService,
            tokenRevocationService = tokenRevocationService,
            userSessionService = userSessionService,
            membershipBaseService = membershipBaseService,
            mfaService = mfaService,
            mfaPendingTokenService = mfaPendingTokenService,
            tenantSwitchService = org.mockito.Mockito.mock(net.uiam.authn.service.impl.TenantSwitchService::class.java),
            permissionContext = permissionContext,
            loginSecurityProperties = net.uiam.authn.config.LoginSecurityProperties()
        )

        val membershipUuid = "01972c34-7f9e-7a58-a887-444444444444"
        `when`(membershipBaseService.getByUuid(membershipUuid)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 501L,
                tenantId = "01972c34-7f9e-7a58-a887-222222222222",
                internalTenantId = 202L,
                spaceId = "01972c34-7f9e-7a58-a887-333333333333",
                internalSpaceId = 303L,
                username = "bob",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null
            )
        )

        controller.logoutAll(
            LogoutAllReq(userId = membershipUuid),
            "Bearer " + fakeJwt("501")
        )

        verify(membershipBaseService).getByUuid(membershipUuid)
        verify(tokenRevocationService).revokeAllUserTokens(501L)
    }

    /** 构造仅用于解析 user_id claim 的最小 JWT（filter 层在真实链路已完成验签）。 */
    private fun fakeJwt(userId: String): String {
        fun b64(x: String) = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(x.toByteArray())
        val header = b64("{\"alg\":\"RS256\"}")
        val payload = b64("{\"user_id\":\"" + userId + "\"}")
        return header + "." + payload + ".sig"
    }

    @Test
    fun `logout all without explicit user should accept token revocation internal user id`() {
        val identityLoginService = mock(IIdentityLoginService::class.java)
        val tokenService = mock(ITokenService::class.java)
        val sessionManagementService = mock(ISessionManagementService::class.java)
        val tokenRevocationService = mock(ITokenRevocationService::class.java)
        val userSessionService = mock(IUserSessionService::class.java)
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val mfaService = mock(IMfaService::class.java)
        val mfaPendingTokenService = mock(MfaPendingTokenService::class.java)
        val controller = AuthController(
            identityLoginService = identityLoginService,
            tokenService = tokenService,
            sessionManagementService = sessionManagementService,
            tokenRevocationService = tokenRevocationService,
            userSessionService = userSessionService,
            membershipBaseService = membershipBaseService,
            mfaService = mfaService,
            mfaPendingTokenService = mfaPendingTokenService,
            tenantSwitchService = org.mockito.Mockito.mock(net.uiam.authn.service.impl.TenantSwitchService::class.java),
            permissionContext = org.mockito.Mockito.mock(net.uiam.authz.security.PermissionContext::class.java),
            loginSecurityProperties = net.uiam.authn.config.LoginSecurityProperties()
        )

        `when`(tokenRevocationService.revokeToken("current-token")).thenReturn(
            TokenRevocationResp(
                success = true,
                message = "ok",
                userId = "808"
            )
        )

        controller.logoutAll(
            LogoutAllReq(),
            "Bearer current-token"
        )

        verify(tokenRevocationService).revokeToken("current-token")
        verify(tokenRevocationService).revokeAllUserTokens(808L)
    }
}
