package net.uiam.authn.service

import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import net.uiam.authn.domain.entity.LoginAttemptEntity
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.domain.entity.TokenExchangeLogEntity
import net.uiam.protocol.oidc.domain.entity.OAuth2AuthorizationEntity

class AuthnLegacyIdentifierContractTest {

    @Test
    fun `legacy authn entities should declare uuid columns`() {
        listOf(
            MfaCredentialEntity::class,
            LoginAttemptEntity::class,
            TokenExchangeLogEntity::class,
            OAuth2AuthorizationEntity::class
        ).forEach { entityClass ->
            assertTrue(
                entityClass.members.any { it.name == "uuid" },
                "${entityClass.simpleName} should declare uuid column"
            )
        }
    }
}
