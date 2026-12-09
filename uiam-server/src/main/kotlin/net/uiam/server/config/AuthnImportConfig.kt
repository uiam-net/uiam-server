package net.uiam.server.config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.IOAuth2ClientManagementService
import net.uiam.authn.service.impl.OAuth2ClientManagementServiceImpl

/**
 * UIAM 认证模块显式配置
 *
 * 显式注册 OAuth2 管理服务的 Bean，确保依赖注入正确工作。
 *
 * 解决问题：
 * - OAuth2ManagementController 中的 clientManagementService 为 null
 * - 多模块项目中 Spring 构造函数注入可能失败
 *
 * @author UIAM Team
 */
@Configuration
class AuthnImportConfig {

    /**
     * 显式注册 OAuth2 客户端管理服务 Bean
     *
     * 使用 @Bean 显式注册，避免依赖 @Service 注解的自动扫描问题。
     * 确保控制器能够正确注入此服务。
     */
    @Bean("oauth2ClientManagementService")
    fun oauth2ClientManagementService(
        applicationRepository: ApplicationRepository,
        passwordEncoder: PasswordEncoder,
        registeredClientRepository: RegisteredClientRepository
    ): IOAuth2ClientManagementService {
        return OAuth2ClientManagementServiceImpl(
            applicationRepository,
            passwordEncoder,
            registeredClientRepository
        )
    }
}
