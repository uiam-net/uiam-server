package net.uiam.gateway.api

/** UIAM 期望状态：网关适配器的生成输入（网关无关）。 */
data class GatewayConfigInput(
    /** UIAM 决策端点全 URL，如 http://uiam:8081/v1/decisions。 */
    val decisionEndpointUrl: String,
    /** UIAM issuer（与签发令牌 iss claim 一致）。 */
    val issuerUrl: String,
    /** UIAM JWKS URL（网关动态拉取，或据此取静态值）。 */
    val jwksUri: String,
    /** 决策注入头白名单（allow 时响应头 → 上游请求头）。 */
    val injectHeaders: List<String>,
    /** 受保护路由清单。 */
    val routes: List<GatewayRoute>,
)

/** 一条受保护路由的网关无关描述。 */
data class GatewayRoute(
    val name: String,
    val pathPrefix: String,
    val upstreamService: String,
    val upstreamPort: Int,
    /** RFC 8707 resource indicator（该路由令牌 aud 必含）。 */
    val resourceIndicator: String,
    /** true = 开启 body 转发做工具级判定（MCP tools/call）。 */
    val toolLevelDecision: Boolean,
)

/** 适配器生成产物：命名分段 + 告示。 */
data class GatewayConfigResult(
    val adapterId: String,
    val format: String,
    val documents: List<GatewayConfigDocument>,
    val notes: List<String>,
)

data class GatewayConfigDocument(val name: String, val content: String)
