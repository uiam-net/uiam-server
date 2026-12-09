package net.uiam.protocol.oidc.config

import io.swagger.v3.core.util.AnnotationsUtils
import io.swagger.v3.oas.annotations.enums.ParameterIn
import io.swagger.v3.oas.models.OpenAPI
import io.swagger.v3.oas.models.Operation
import io.swagger.v3.oas.models.PathItem
import io.swagger.v3.oas.models.SpecVersion
import io.swagger.v3.oas.models.headers.Header
import io.swagger.v3.oas.models.media.*
import io.swagger.v3.oas.models.parameters.HeaderParameter
import io.swagger.v3.oas.models.parameters.Parameter
import io.swagger.v3.oas.models.parameters.RequestBody
import io.swagger.v3.oas.models.responses.ApiResponse
import io.swagger.v3.oas.models.responses.ApiResponses
import org.apache.commons.lang3.reflect.FieldUtils
import org.slf4j.LoggerFactory
import org.springdoc.core.configuration.oauth2.SpringDocOAuth2AuthorizationServerMetadata
import org.springdoc.core.configuration.oauth2.SpringDocOAuth2Token
import org.springdoc.core.configuration.oauth2.SpringDocOAuth2TokenIntrospection
import org.springframework.context.ApplicationContext
import org.springframework.http.HttpMethod
import org.springframework.http.HttpStatus
import org.springframework.security.oauth2.core.AuthorizationGrantType
import org.springframework.security.oauth2.core.OAuth2Error
import org.springframework.security.oauth2.server.authorization.oidc.web.OidcLogoutEndpointFilter
import org.springframework.security.oauth2.server.authorization.oidc.web.OidcProviderConfigurationEndpointFilter
import org.springframework.security.oauth2.server.authorization.oidc.web.OidcUserInfoEndpointFilter
import org.springframework.security.oauth2.server.authorization.web.*
import org.springframework.security.web.FilterChainProxy
import org.springframework.security.web.SecurityFilterChain
import org.springframework.security.web.context.AbstractSecurityWebApplicationInitializer
import org.springframework.security.web.util.matcher.RequestMatcher

private const val APPLICATION_JSON_VALUE = "application/json"
private const val APPLICATION_PROBLEM_JSON_VALUE = "application/problem+json"
private const val APPLICATION_FORM_URLENCODED_VALUE = "application/x-www-form-urlencoded"

class SpringSecurityEndpointUtils<T : Any>(private val filterClass: Class<T>) {

    fun findEndpoint(securityFilterChain: SecurityFilterChain): T? {
        for (filter in securityFilterChain.filters) {
            if (filterClass.isInstance(filter)) {
                @Suppress("UNCHECKED_CAST")
                return filter as T
            }
        }
        return null
    }
}

class OidcOpenApiCustomizer {

    private val logger = LoggerFactory.getLogger(OidcOpenApiCustomizer::class.java)

    companion object {
        private const val ENDPOINT_TAG = "OIDC API"
    }

    fun customise(openApi: OpenAPI, applicationContext: ApplicationContext) {
        logger.info("OidcOpenApiCustomizer.customise() called - starting to add OAuth2/OIDC endpoints")
        val filterChainProxy = applicationContext.getBean(
            AbstractSecurityWebApplicationInitializer.DEFAULT_FILTER_NAME,
            FilterChainProxy::class.java
        )
        val openapi31 = SpecVersion.V31 == openApi.specVersion

        logger.info("Found ${filterChainProxy.filterChains.size} security filter chains")
        for (filterChain in filterChainProxy.filterChains) {
            logger.info("Processing filter chain with ${filterChain.filters.size} filters")
            getNimbusJwkSetEndpoint(openApi, filterChain, openapi31)
            getOidcProviderConfigurationEndpoint(openApi, filterChain, openapi31)
            getOAuth2TokenEndpoint(openApi, filterChain, openapi31)
            getOAuth2AuthorizationEndpoint(openApi, filterChain, openapi31)
            getOAuth2TokenIntrospectionEndpointFilter(openApi, filterChain, openapi31)
            getOAuth2TokenRevocationEndpointFilter(openApi, filterChain, openapi31)
            getOidcUserInfoEndpoint(openApi, filterChain)
            getOidcLogoutEndpoint(openApi, filterChain)
        }


        logger.info("OidcOpenApiCustomizer.customise() completed - total paths in OpenAPI: ${openApi.paths.size}")
    }

    private fun getOAuth2TokenRevocationEndpointFilter(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OAuth2TokenRevocationEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)
        if (oAuth2EndpointFilter != null) {
            logger.info("Found OAuth2TokenRevocationEndpointFilter")
            val apiResponses = ApiResponses()
            apiResponses.addApiResponse(
                HttpStatus.OK.value().toString(),
                ApiResponse().description(HttpStatus.OK.reasonPhrase)
            )
            buildApiResponsesOnInternalServerError(apiResponses)
            buildApiResponsesOnBadRequest(apiResponses, openApi, openapi31)
            val operation = buildOperation(apiResponses)

            val schema = ObjectSchema()
                .addProperty("token", StringSchema())
                .addProperty("token_type_hint", StringSchema())

            val requestBody = RequestBody()
                .content(
                    Content().addMediaType(
                        APPLICATION_FORM_URLENCODED_VALUE,
                        MediaType().schema(schema)
                    )
                )
            operation.requestBody = requestBody
            buildPath(
                oAuth2EndpointFilter,
                "tokenRevocationEndpointMatcher",
                openApi,
                operation,
                HttpMethod.POST
            )
        } else {
            logger.debug("OAuth2TokenRevocationEndpointFilter not found in security filter chain")
        }
    }

    private fun getOAuth2TokenIntrospectionEndpointFilter(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OAuth2TokenIntrospectionEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)
        if (oAuth2EndpointFilter != null) {
            logger.info("Found OAuth2TokenIntrospectionEndpointFilter")
            val apiResponses = ApiResponses()
            buildApiResponsesOnSuccess(
                apiResponses,
                AnnotationsUtils.resolveSchemaFromType(
                    SpringDocOAuth2TokenIntrospection::class.java,
                    openApi.components,
                    null,
                    openapi31
                )
            )
            buildApiResponsesOnInternalServerError(apiResponses)
            buildApiResponsesOnBadRequest(apiResponses, openApi, openapi31)

            val operation = buildOperation(apiResponses)
            val requestSchema = ObjectSchema()
                .addProperty("token", StringSchema())
                .addProperty("token_type_hint", StringSchema())
                .addProperty(
                    "additionalParameters",
                    ObjectSchema().additionalProperties(StringSchema())
                )

            val requestBody = RequestBody().content(
                Content().addMediaType(
                    APPLICATION_FORM_URLENCODED_VALUE,
                    MediaType().schema(requestSchema)
                )
            )
            operation.requestBody = requestBody
            buildPath(
                oAuth2EndpointFilter,
                "tokenIntrospectionEndpointMatcher",
                openApi,
                operation,
                HttpMethod.POST
            )
        } else {
            logger.debug("OAuth2TokenIntrospectionEndpointFilter not found in security filter chain")
        }
    }

    private fun getOidcProviderConfigurationEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OidcProviderConfigurationEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)
        if (oAuth2EndpointFilter != null) {
            logger.info("Found OidcProviderConfigurationEndpointFilter")
            val apiResponses = ApiResponses()
            buildApiResponsesOnSuccess(
                apiResponses,
                AnnotationsUtils.resolveSchemaFromType(
                    SpringDocOAuth2AuthorizationServerMetadata::class.java,
                    openApi.components,
                    null,
                    openapi31
                )
            )
            buildApiResponsesOnInternalServerError(apiResponses)
            val operation = buildOperation(apiResponses)

            // 尝试从过滤器获取路径模式
            try {
                buildPath(
                    oAuth2EndpointFilter,
                    "requestMatcher",
                    openApi,
                    operation,
                    HttpMethod.GET
                )
            } catch (e: Exception) {
                logger.warn("Failed to extract pattern from OidcProviderConfigurationEndpointFilter: ${e.message}")
                // 如果反射失败，直接添加默认路径
                val defaultPath = "/oidc/.well-known/openid-configuration"
                val pathItem = PathItem()
                pathItem.get(operation)
                openApi.paths.addPathItem(defaultPath, pathItem)
                logger.info("Added default OIDC discovery endpoint to OpenAPI: $defaultPath")
            }
        } else {
            logger.debug("OidcProviderConfigurationEndpointFilter not found in security filter chain")
            // 如果过滤器不存在，直接添加默认路径
            val defaultPath = "/oidc/.well-known/openid-configuration"
            val apiResponses = ApiResponses()
            buildApiResponsesOnSuccess(
                apiResponses,
                AnnotationsUtils.resolveSchemaFromType(
                    SpringDocOAuth2AuthorizationServerMetadata::class.java,
                    openApi.components,
                    null,
                    openapi31
                )
            )
            buildApiResponsesOnInternalServerError(apiResponses)
            val operation = buildOperation(apiResponses)
            val pathItem = PathItem()
            pathItem.get(operation)
            openApi.paths.addPathItem(defaultPath, pathItem)
            logger.info("Added default OIDC discovery endpoint to OpenAPI: $defaultPath")
        }
    }

    private fun getNimbusJwkSetEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            NimbusJwkSetEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)
        if (oAuth2EndpointFilter != null) {
            logger.info("Found NimbusJwkSetEndpointFilter")
            val apiResponses = ApiResponses()
            val schema = MapSchema()
            schema.addProperty(
                "keys",
                ArraySchema().items(ObjectSchema().additionalProperties(true))
            )

            val response = ApiResponse().description(HttpStatus.OK.reasonPhrase)
                .content(
                    Content().addMediaType(
                        APPLICATION_JSON_VALUE,
                        MediaType().schema(schema)
                    )
                )
            apiResponses.addApiResponse(HttpStatus.OK.value().toString(), response)
            buildApiResponsesOnInternalServerError(apiResponses)
            buildApiResponsesOnBadRequest(apiResponses, openApi, openapi31)

            val operation = buildOperation(apiResponses)
            operation.responses(apiResponses)

            buildPath(
                oAuth2EndpointFilter,
                "requestMatcher",
                openApi,
                operation,
                HttpMethod.GET
            )
        } else {
            logger.debug("NimbusJwkSetEndpointFilter not found in security filter chain")
        }
    }

    private fun getOAuth2TokenEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OAuth2TokenEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)

        if (oAuth2EndpointFilter != null) {
            logger.info("Found OAuth2TokenEndpointFilter")
            val apiResponses = ApiResponses()
            buildApiResponsesOnSuccess(
                apiResponses,
                AnnotationsUtils.resolveSchemaFromType(
                    SpringDocOAuth2Token::class.java,
                    openApi.components,
                    null,
                    openapi31
                )
            )
            buildApiResponsesOnInternalServerError(apiResponses)
            buildApiResponsesOnBadRequest(apiResponses, openApi, openapi31)
            buildOAuth2Error(openApi, apiResponses, HttpStatus.UNAUTHORIZED, openapi31)
            val operation = buildOperation(apiResponses)

            val requestSchema = ObjectSchema()
                .addProperty(
                    "grant_type",
                    StringSchema()
                        .addEnumItem(AuthorizationGrantType.AUTHORIZATION_CODE.value)
                        .addEnumItem(AuthorizationGrantType.REFRESH_TOKEN.value)
                        .addEnumItem(AuthorizationGrantType.CLIENT_CREDENTIALS.value)
                        .addEnumItem("password")
                )
                .addProperty("code", StringSchema())
                .addProperty("redirect_uri", StringSchema())
                .addProperty("refresh_token", StringSchema())
                .addProperty("scope", StringSchema())
                .addProperty("client_id", StringSchema())
                .addProperty("client_secret", StringSchema())
                .addProperty("client_assertion_type", StringSchema())
                .addProperty("client_assertion", StringSchema())
                .addProperty("username", StringSchema())
                .addProperty("password", StringSchema())
                .addProperty(
                    "additionalParameters",
                    ObjectSchema().additionalProperties(StringSchema())
                )

            val requestBody = RequestBody().content(
                Content().addMediaType(
                    APPLICATION_FORM_URLENCODED_VALUE,
                    MediaType().schema(requestSchema)
                )
            )
            operation.requestBody = requestBody
            operation.addParametersItem(HeaderParameter().name("Authorization"))

            buildPath(
                oAuth2EndpointFilter,
                "tokenEndpointMatcher",
                openApi,
                operation,
                HttpMethod.POST
            )
        } else {
            logger.debug("OAuth2TokenEndpointFilter not found in security filter chain")
        }
    }

    private fun getOAuth2AuthorizationEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain,
        openapi31: Boolean
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OAuth2AuthorizationEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)
        if (oAuth2EndpointFilter != null) {
            logger.info("Found OAuth2AuthorizationEndpointFilter")
            val apiResponses = ApiResponses()

            buildApiResponsesOnInternalServerError(apiResponses)

            apiResponses.addApiResponse(
                HttpStatus.BAD_REQUEST.value().toString(),
                ApiResponse().description(HttpStatus.BAD_REQUEST.reasonPhrase)
                    .content(
                        Content().addMediaType(APPLICATION_PROBLEM_JSON_VALUE, MediaType())
                            .addMediaType(APPLICATION_JSON_VALUE, MediaType())
                    )
            )

            apiResponses.addApiResponse(
                HttpStatus.FOUND.value().toString(),
                ApiResponse().description(HttpStatus.FOUND.reasonPhrase)
                    .addHeaderObject("Location", Header().schema(StringSchema()))
            )

            val operation = buildOperation(apiResponses)
            operation.addParametersItem(
                Parameter().name("client_id")
                    .`in`(ParameterIn.QUERY.toString())
                    .description("客户端ID")
                    .required(true)
                    .schema(StringSchema())
            )
            operation.addParametersItem(
                Parameter().name("response_type")
                    .`in`(ParameterIn.QUERY.toString())
                    .description("响应类型")
                    .required(true)
                    .schema(
                        StringSchema()
                            .addEnumItem("code")
                            .addEnumItem("token")
                            .addEnumItem("id_token")
                    )
            )
            operation.addParametersItem(
                Parameter().name("redirect_uri")
                    .`in`(ParameterIn.QUERY.toString())
                    .description("重定向URI")
                    .schema(StringSchema().pattern("https?://.+"))
            )
            operation.addParametersItem(
                Parameter().name("state")
                    .`in`(ParameterIn.QUERY.toString())
                    .description("state")
                    .schema(StringSchema())
            )

            buildPath(
                oAuth2EndpointFilter,
                "authorizationEndpointMatcher",
                openApi,
                operation,
                HttpMethod.GET
            )
        } else {
            logger.debug("OAuth2AuthorizationEndpointFilter not found in security filter chain")
        }
    }

    private fun getOidcUserInfoEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OidcUserInfoEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)

        if (oAuth2EndpointFilter != null) {
            logger.info("Found OidcUserInfoEndpointFilter")
            val apiResponses = ApiResponses()
            val schema = ObjectSchema().additionalProperties(StringSchema())
            buildApiResponsesOnSuccess(apiResponses, schema)
            buildApiResponsesOnInternalServerError(apiResponses)
            val operation = buildOperation(apiResponses)
            buildPath(
                oAuth2EndpointFilter,
                "userInfoEndpointMatcher",
                openApi,
                operation,
                HttpMethod.GET
            )
        } else {
            logger.debug("OidcUserInfoEndpointFilter not found in security filter chain")
        }
    }

    private fun getOidcLogoutEndpoint(
        openApi: OpenAPI,
        securityFilterChain: SecurityFilterChain
    ) {
        val oAuth2EndpointFilter = SpringSecurityEndpointUtils(
            OidcLogoutEndpointFilter::class.java
        ).findEndpoint(securityFilterChain)

        if (oAuth2EndpointFilter != null) {
            logger.info("Found OidcLogoutEndpointFilter")
            val apiResponses = ApiResponses()
            val schema = ObjectSchema().additionalProperties(StringSchema())
            buildApiResponsesOnSuccess(apiResponses, schema)
            buildApiResponsesOnInternalServerError(apiResponses)
            val operation = buildOperation(apiResponses)
            buildPath(
                oAuth2EndpointFilter,
                "logoutEndpointMatcher",
                openApi,
                operation,
                HttpMethod.POST
            )
        } else {
            logger.debug("OidcLogoutEndpointFilter not found in security filter chain")
        }
    }

    private fun buildOperation(apiResponses: ApiResponses): Operation {
        val operation = Operation()
        operation.addTagsItem(ENDPOINT_TAG)
        operation.responses(apiResponses)
        return operation
    }

    private fun buildApiResponsesOnSuccess(apiResponses: ApiResponses, schema: Schema<*>): ApiResponses {
        val response = ApiResponse().description(HttpStatus.OK.reasonPhrase)
            .content(
                Content().addMediaType(
                    APPLICATION_JSON_VALUE,
                    MediaType().schema(schema)
                )
            )
        apiResponses.addApiResponse(HttpStatus.OK.value().toString(), response)
        return apiResponses
    }

    private fun buildApiResponsesOnInternalServerError(apiResponses: ApiResponses): ApiResponses {
        apiResponses.addApiResponse(
            HttpStatus.INTERNAL_SERVER_ERROR.value().toString(),
            ApiResponse().description(HttpStatus.INTERNAL_SERVER_ERROR.reasonPhrase)
        )
        return apiResponses
    }

    private fun buildApiResponsesOnBadRequest(
        apiResponses: ApiResponses,
        openApi: OpenAPI,
        openapi31: Boolean
    ): ApiResponses {
        buildOAuth2Error(openApi, apiResponses, HttpStatus.BAD_REQUEST, openapi31)
        return apiResponses
    }

    private fun buildOAuth2Error(
        openApi: OpenAPI,
        apiResponses: ApiResponses,
        httpStatus: HttpStatus,
        openapi31: Boolean
    ) {
        val oAuth2ErrorSchema = AnnotationsUtils.resolveSchemaFromType(
            OAuth2Error::class.java,
            openApi.components,
            null,
            openapi31
        )
        apiResponses.addApiResponse(
            httpStatus.value().toString(),
            ApiResponse().description(httpStatus.reasonPhrase)
                .content(
                    Content().addMediaType(
                        APPLICATION_JSON_VALUE,
                        MediaType().schema(oAuth2ErrorSchema)
                    )
                )
        )
    }

    private fun buildPath(
        oAuth2EndpointFilter: Any,
        matcherFieldName: String,
        openApi: OpenAPI,
        operation: Operation,
        requestMethod: HttpMethod
    ) {
        try {
            logger.info("Attempting to add endpoint for filter: ${oAuth2EndpointFilter.javaClass.simpleName}, matcher field: $matcherFieldName")
            val tokenEndpointMatcherField = FieldUtils.getDeclaredField(
                oAuth2EndpointFilter.javaClass,
                matcherFieldName,
                true
            )
            val endpointMatcher = tokenEndpointMatcherField.get(oAuth2EndpointFilter) as RequestMatcher
            logger.info("Found request matcher: ${endpointMatcher.javaClass.simpleName}")
            var pattern: String? = null

            if (endpointMatcher.javaClass.simpleName == "AntPathRequestMatcher") {
                val patternField = FieldUtils.getDeclaredField(endpointMatcher.javaClass, "pattern", true)
                pattern = patternField.get(endpointMatcher) as? String
                logger.info("Found pattern from AntPathRequestMatcher: $pattern")
            } else if (endpointMatcher.javaClass.simpleName == "PathPatternRequestMatcher") {
                val patternField = FieldUtils.getDeclaredField(endpointMatcher.javaClass, "pattern", true)
                val pathPattern = patternField.get(endpointMatcher)
                pattern = pathPattern.toString()
                logger.info("Found pattern from PathPatternRequestMatcher: $pattern")
            } else if (endpointMatcher.javaClass.simpleName == "OrRequestMatcher") {
                val requestMatchersField = FieldUtils.getDeclaredField(
                    endpointMatcher.javaClass,
                    "requestMatchers",
                    true
                )
                val requestMatchers = requestMatchersField.get(endpointMatcher) as Iterable<*>
                logger.info("Found ${requestMatchers.count()} request matchers in OrRequestMatcher")
                for (requestMatcher in requestMatchers) {
                    if (requestMatcher != null && requestMatcher.javaClass.simpleName == "AntPathRequestMatcher") {
                        val patternField = FieldUtils.getDeclaredField(requestMatcher.javaClass, "pattern", true)
                        pattern = patternField.get(requestMatcher) as? String
                        logger.info("Found pattern from AntPathRequestMatcher in OrRequestMatcher: $pattern")
                        if (pattern != null) break
                    } else if (requestMatcher != null && requestMatcher.javaClass.simpleName == "PathPatternRequestMatcher") {
                        val patternField = FieldUtils.getDeclaredField(requestMatcher.javaClass, "pattern", true)
                        val pathPattern = patternField.get(requestMatcher)
                        pattern = pathPattern.toString()
                        logger.info("Found pattern from PathPatternRequestMatcher in OrRequestMatcher: $pattern")
                        break
                    }
                }
            } else {
                logger.warn("Unsupported request matcher type: ${endpointMatcher.javaClass.simpleName}")
            }

            if (pattern != null) {
                val pathItem = PathItem()
                if (HttpMethod.POST == requestMethod) {
                    pathItem.post(operation)
                } else if (HttpMethod.GET == requestMethod) {
                    pathItem.get(operation)
                }
                openApi.paths.addPathItem(pattern, pathItem)
                logger.info("Added OAuth2/OIDC endpoint to OpenAPI: $pattern ($requestMethod)")
            } else {
                logger.warn("Failed to extract pattern from request matcher for ${oAuth2EndpointFilter.javaClass.simpleName}")
            }
        } catch (e: Exception) {
            logger.warn("Failed to add OAuth2/OIDC endpoint: ${e.message}", e)
        }
    }

}
