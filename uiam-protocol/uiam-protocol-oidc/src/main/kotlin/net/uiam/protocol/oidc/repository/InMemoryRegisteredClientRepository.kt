package net.uiam.protocol.oidc.repository

import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.ClientAuthenticationMethod
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings
import java.time.Duration

/**
 * 内存中的测试客户端仓储实现
 * 
 * 仅用于开发测试，总是返回一个有效的测试客户端
 * 
 * @author UIAM Team
 */
class InMemoryRegisteredClientRepository : RegisteredClientRepository {

    companion object {
        private val TEST_CLIENT = RegisteredClient.withId("uiam-test-client")
            .clientId("test-client")
            .clientSecret("{noop}test-client-secret")
            .clientName("UIAM Test Client")
            .clientAuthenticationMethods {
                it.add(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                it.add(ClientAuthenticationMethod.CLIENT_SECRET_POST)
            }
            .authorizationGrantTypes {
                it.add(AuthorizationGrantType("password"))
                it.add(AuthorizationGrantType.REFRESH_TOKEN)
                it.add(AuthorizationGrantType.CLIENT_CREDENTIALS)
                it.add(AuthorizationGrantType.AUTHORIZATION_CODE)
            }
            .redirectUris {
				it.add("http://localhost:8081/authorized")
            }
            .postLogoutRedirectUris {
				it.add("http://localhost:8081/logged-out")
            }
            .scopes {
                it.add("openid")
                it.add("profile")
                it.add("email")
            }
            .clientSettings(
                ClientSettings.builder()
                    .requireAuthorizationConsent(false)
                    .requireProofKey(false)
                    .build()
            )
            .tokenSettings(
                TokenSettings.builder()
                    .accessTokenTimeToLive(Duration.ofHours(2))
                    .refreshTokenTimeToLive(Duration.ofDays(7))
                    .reuseRefreshTokens(true)
                    .build()
            )
            .build()
    }

    override fun save(registeredClient: RegisteredClient) {
        // 不做任何操作，因为这是一个测试实现
    }

    override fun findById(id: String): RegisteredClient? {
        return TEST_CLIENT
    }

    override fun findByClientId(clientId: String): RegisteredClient? {
        println("DEBUG: InMemoryRegisteredClientRepository.findByClientId('$clientId') called")
        // 总是返回测试客户端，忽略传入的 clientId
        println("DEBUG: Returning test client with clientId: '${TEST_CLIENT.clientId}'")
        println("DEBUG: Test client secret: '${TEST_CLIENT.clientSecret}'")
        println("DEBUG: Test client grant types: ${TEST_CLIENT.authorizationGrantTypes}")
        println("DEBUG: Test client auth methods: ${TEST_CLIENT.clientAuthenticationMethods}")
        return TEST_CLIENT
    }
}
