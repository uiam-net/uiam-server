package net.uiam.authn.controller

import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.req.WebAuthnAttestationOptionsReq
import net.uiam.authn.domain.resp.WebAuthnAuthenticatorResp
import net.uiam.authn.domain.resp.WebAuthnRegistrationResp
import net.uiam.authn.domain.resp.WebAuthnUserResp
import net.uiam.authn.service.IWebAuthnService
import net.uiam.authn.support.PasskeyRateLimiter
import net.uiam.core.context.RequestContext

class WebAuthnControllerUuidContractTest {

    @Test
    fun `attestation options should use request context internal ids instead of security subject`() {
        val webAuthnService = mock(IWebAuthnService::class.java)
        val passkeyRateLimiter = mock(PasskeyRateLimiter::class.java)
        val controller = WebAuthnController(webAuthnService, passkeyRateLimiter)
        val response = WebAuthnRegistrationResp(
            challenge = "challenge",
            rpId = "localhost",
            rpName = "UIAM",
            user = WebAuthnUserResp(
                id = "01972c34-7f9e-7a58-a887-555555555555",
                name = "alice",
                displayName = "Passkey"
            ),
            timeout = 300_000,
            userVerification = "preferred",
            attestation = "none",
            authenticatorSelection = WebAuthnAuthenticatorResp(
                residentKey = "preferred"
            )
        )
        `when`(webAuthnService.startRegistration(202L, 101L, "Passkey")).thenReturn(response)
        RequestContext.setTenantId(202L)
        RequestContext.setUserId(101L)

        try {
            controller.attestationOptions(WebAuthnAttestationOptionsReq())
        } finally {
            RequestContext.clear()
        }

        verify(webAuthnService).startRegistration(202L, 101L, "Passkey")
    }
}
