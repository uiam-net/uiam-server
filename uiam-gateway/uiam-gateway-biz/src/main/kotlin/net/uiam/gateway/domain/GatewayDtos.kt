package net.uiam.gateway.domain

import jakarta.validation.Valid
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.Pattern
import net.uiam.gateway.api.GatewayConfigDocument
import net.uiam.gateway.api.GatewayConfigInput
import net.uiam.gateway.api.GatewayConfigResult
import net.uiam.gateway.api.GatewayRoute
import net.uiam.gateway.api.UiIamDecisionHeaders

data class GatewayRouteReq(
    @field:NotBlank val name: String = "",
    // 语义校验：网关路由前缀必须以 "/" 开头（spec §5 路由匹配语义）
    @field:Pattern(regexp = "^/.+") val pathPrefix: String = "",
    @field:NotBlank val upstreamService: String = "",
    // TCP 端口合法范围——越界端口会产出无法生效的网关配置
    @field:Min(1) @field:Max(65535) val upstreamPort: Int = 80,
    @field:NotBlank val resourceIndicator: String = "",
    val toolLevelDecision: Boolean = false,
)

data class GenerateGatewayConfigReq(
    // 语义校验：http(s)://host[:port]/v1/decisions（spec §5 全 URL 约定）。
    // 缺 host 的 URL 会让 Higress 适配器 URI 解析 requireNotNull(uri.host) 失败，
    // 把管理员输入错误升级成 500——必须在 @Valid 层挡成 400。
    @field:NotBlank
    @field:Pattern(regexp = "^https?://[^/\\s]+/v1/decisions/?$")
    val decisionEndpointUrl: String = "",
    @field:NotBlank val issuerUrl: String = "",
    @field:NotBlank val jwksUri: String = "",
    val injectHeaders: List<String>? = null,
    // @Valid 级联：不加的话 GatewayRouteReq 内的 @Pattern/@Min/@Max 在 @Valid 边界不会执行（评审修复时实测发现）
    @field:Valid
    @field:NotEmpty
    val routes: List<GatewayRouteReq> = emptyList(),
)

data class GatewayAdapterResp(
    val id: String,
    val displayName: String,
    val version: String,
    val capabilities: List<String>,
)

data class GatewayConfigResp(
    val adapterId: String,
    val format: String,
    val documents: List<GatewayConfigDocument>,
    val notes: List<String>,
)

fun GatewayRouteReq.toModel(): GatewayRoute = GatewayRoute(
    name = name, pathPrefix = pathPrefix, upstreamService = upstreamService,
    upstreamPort = upstreamPort, resourceIndicator = resourceIndicator,
    toolLevelDecision = toolLevelDecision,
)

fun GenerateGatewayConfigReq.toModel(): GatewayConfigInput = GatewayConfigInput(
    decisionEndpointUrl = decisionEndpointUrl, issuerUrl = issuerUrl, jwksUri = jwksUri,
    injectHeaders = injectHeaders?.takeIf { it.isNotEmpty() } ?: UiIamDecisionHeaders.ALL,
    routes = routes.map { it.toModel() },
)

fun GatewayConfigResult.toResp(): GatewayConfigResp = GatewayConfigResp(
    adapterId = adapterId, format = format, documents = documents, notes = notes,
)
