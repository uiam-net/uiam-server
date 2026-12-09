package net.uiam.server.config

import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.oas.models.info.Info
import io.swagger.v3.oas.models.servers.Server
import org.springdoc.core.models.GroupedOpenApi
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

/**
 * Swagger/OpenAPI 配置
 *
 * @author UIAM Team
 * @since 2026-02-18
 */
@Configuration
class SwaggerConfig {

    @Bean
    fun sysAdminApi(): GroupedOpenApi {
        return GroupedOpenApi.builder()
            .group("系统管理")
            .pathsToMatch("/sysv1/**")
            .build()
    }

    @Bean
    fun tenantAdminApi(): GroupedOpenApi {
        return GroupedOpenApi.builder()
            .group("租户工作台")
            .pathsToMatch("/admv1/**")
            .build()
    }

    @Bean
    fun businessApi(): GroupedOpenApi {
        return GroupedOpenApi.builder()
            .group("业务API")
            .pathsToMatch("/v1/**")
            .pathsToExclude("/v1/authn/**") // 排除了应用级认证，避免冲突
            .build()
    }

    @Bean
    fun applicationAuthApi(): GroupedOpenApi {
        return GroupedOpenApi.builder()
            .group("应用级认证")
            .pathsToMatch("/v1/authn/**") // 重新启用了专有分组
            .build()
    }

    @Bean
    fun agentFederationApi(): GroupedOpenApi {
        return GroupedOpenApi.builder()
            .group("Agent联邦与协议发现")
            .pathsToMatch("/oauth2/workload-token", "/.well-known/**", "/mcp")
            .build()
    }

    // @Bean
    // fun oidcProtocolApi(): GroupedOpenApi {
    //     return GroupedOpenApi.builder()
    //         .group("OIDC协议")
    //         .pathsToMatch("/v1/oidc/**")
    //         .build()
    // }

    @Bean
    fun openApiConfig(): OpenAPI {
        val projectName = "UIAM"
        val version = "1.0.0"
        val description = "Universal Identity and Access Management System"

        val info = Info()
            .title(projectName)
            .version(version)
            .description(description)

        val serverList = mutableListOf<Server>()

        val localServer = Server()
            .url("http://localhost:8081")
            .description("本地开发环境")
        serverList.add(localServer)

        val uatServer = Server()
            .url("https://uat.uiam.example.com")
            .description("UAT 测试环境")
        serverList.add(uatServer)

        val prodServer = Server()
            .url("https://uiam.example.com")
            .description("生产环境")
        serverList.add(prodServer)

        return OpenAPI()
            .info(info)
            .servers(serverList)
    }
}
