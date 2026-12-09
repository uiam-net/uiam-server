package net.uiam.gateway.higress

import org.springframework.stereotype.Component
import net.uiam.gateway.api.GatewayAdapter
import net.uiam.gateway.api.GatewayCapability
import net.uiam.gateway.api.GatewayConfigDocument
import net.uiam.gateway.api.GatewayConfigInput
import net.uiam.gateway.api.GatewayConfigResult
import net.uiam.gateway.api.GatewayRoute
import java.net.URI

/**
 * Higress 适配器（v1：路由级插件配置生成）。
 *
 * 输出为 GW1-CONFIG 样稿（见 docs/research/uiam-gateway/GW1-CONFIG.md）的代码化：
 * 每路由一份「route + ext-auth」文档 + 一份全局 jwt-auth consumer 文档。
 * 字段名与嵌套层次已经 GW-0 实测校准（2026-09-05，[GW0-NOTES.md] 为字段权威）：
 * ext-auth 为 snake_case schema（`http_service.endpoint` / `authorization_request` / `authorization_response`），
 * 插件实例挂路由即生效（路由即匹配域，无 match 字段）。
 */
@Component
class HigressGatewayAdapter : GatewayAdapter {

    override val id: String = "higress"
    override val displayName: String = "Higress AI Gateway"
    override val version: String = "1.0.0"

    override fun capabilities(): Set<GatewayCapability> = setOf(GatewayCapability.ROUTE_PLUGIN_CONFIG)

    override fun generateConfig(input: GatewayConfigInput): GatewayConfigResult {
        val routeNames = input.routes.map { it.name }
        require(routeNames.toSet().size == routeNames.size) {
            "路由名重复: ${routeNames.groupBy { it }.filterValues { it.size > 1 }.keys}"
        }
        val uri = URI.create(input.decisionEndpointUrl)
        val host = requireNotNull(uri.host) { "decisionEndpointUrl 缺少 host: ${input.decisionEndpointUrl}" }
        // 显式端口优先；缺省按 scheme 补默认端口（https→443，其余→80）
        val port = if (uri.port > 0) uri.port else if (uri.scheme.equals("https", ignoreCase = true)) 443 else 80

        val documents = buildList {
            add(jwtAuthDoc(input))
            input.routes.forEach { add(routeDoc(input, it, host, port)) }
        }
        return GatewayConfigResult(
            adapterId = id,
            format = "yaml",
            documents = documents,
            notes = notes(input),
        )
    }

    private fun jwtAuthDoc(input: GatewayConfigInput): GatewayConfigDocument = GatewayConfigDocument(
        name = "jwt-auth-consumer",
        content = Yaml.emit(
            linkedMapOf(
                "jwt-auth" to linkedMapOf(
                    "consumers" to listOf(
                        linkedMapOf(
                            "name" to "uiam-issued",
                            "issuer" to input.issuerUrl,
                            // GW-0 实测：jwt-auth 无 jwksUri/OIDC 动态发现字段，维持静态粘贴 + 密钥轮换脚本
                            "jwks" to "<从 ${input.jwksUri} 获取>",
                            // 实测 schema 无 claims_to_verify（验签+exp 为插件内置行为），不再生成
                        )
                    ),
                    "global_auth" to false,
                )
            )
        ),
    )

    private fun routeDoc(
        input: GatewayConfigInput,
        route: GatewayRoute,
        host: String,
        port: Int,
    ): GatewayConfigDocument {
        val authorizationRequest = linkedMapOf<String, Any>(
            // GW-0 实测：allowed_headers 缺省不放行，authorization 与 x-tenant-id 必须显式 exact 放行
            //（缺 x-tenant-id 时决策端点 400 missing_tenant）
            "allowed_headers" to listOf(
                linkedMapOf<String, Any>("exact" to "authorization"),
                linkedMapOf<String, Any>("exact" to "x-tenant-id"),
                linkedMapOf<String, Any>("exact" to "x-space-id"),
                linkedMapOf<String, Any>("exact" to "x-execution-mandate"),
                linkedMapOf<String, Any>("exact" to "x-biz-ref"),
                linkedMapOf<String, Any>("exact" to "dpop"),
            ),
            // RFC 8707 resource indicator 按路由注入（GW-0 实测可用）
            "headers_to_add" to linkedMapOf<String, Any>("x-uiam-resource" to route.resourceIndicator),
            "with_request_body" to route.toolLevelDecision,
        )
        if (route.toolLevelDecision) {
            // 仅 body 转发时有意义；超限网关直接 413（GW-0 实测）= fail-closed 语义
            authorizationRequest["max_request_body_bytes"] = MAX_REQUEST_BODY_BYTES
        }
        val httpService = linkedMapOf<String, Any>(
            "endpoint_mode" to Yaml.Plain("forward_auth"),
            // GW-0 实测 endpoint 形态：{服务源名}.static + service_port（无 destination）
            "endpoint" to linkedMapOf<String, Any>(
                "service_name" to "$host.static",
                "service_port" to port,
                "path" to "/v1/decisions",
                "request_method" to Yaml.Plain("POST"),
            ),
            "timeout" to 500,
            "authorization_request" to authorizationRequest,
            "authorization_response" to linkedMapOf<String, Any>(
                "allowed_upstream_headers" to input.injectHeaders.map {
                    linkedMapOf<String, Any>("exact" to it)
                },
                "allowed_client_headers_on_denied" to listOf(
                    linkedMapOf<String, Any>("exact" to "retry-after"),
                    linkedMapOf<String, Any>("exact" to "x-uiam-decision-id"),
                ),
            ),
        )
        return GatewayConfigDocument(
            name = "route-${route.name}",
            content = Yaml.emit(
                linkedMapOf(
                    "route" to linkedMapOf(
                        "name" to route.name,
                        "path" to route.pathPrefix + "/*",
                        "upstream" to linkedMapOf<String, Any>(
                            "service" to route.upstreamService, "port" to route.upstreamPort,
                        ),
                    ),
                    // 插件实例挂在路由上（/v1/routes/{route}/plugin-instances/ext-auth），
                    // 实例仅 fail-closed 底线 + http_service 两个字段（GW-0 实测最终可用配置）
                    "ext-auth" to linkedMapOf<String, Any>(
                        // fail-closed 是本生成器的硬编码底线（spec 决策端点 §9），输入不可覆盖
                        "failure_mode_allow" to false,
                        "http_service" to httpService,
                    ),
                )
            ),
        )
    }

    private fun notes(input: GatewayConfigInput): List<String> = buildList {
        add("字段名经 GW-0 实测校准（2026-09-05，见 GW0-NOTES.md）；插件实例挂在路由上（/v1/routes/{route}/plugin-instances/ext-auth），路由即匹配域，无 match 字段。")
        add("jwks 为占位：从 ${input.jwksUri} 取值粘贴；GW-0 实测 jwt-auth 不支持 jwksUri/OIDC 动态发现，维持静态粘贴 + 密钥轮换脚本；实测 schema 无 claims_to_verify 字段（验签+exp 为插件内置）。")
        add("x-uiam-resource 已按路由经 authorization_request.headers_to_add 注入（RFC 8707，GW-0 实测可用）；UIAM 侧 uiam.decision.resource-mappings 仅作无头兜底。")
        add("allowed_headers 实测必须显式含 authorization 与 x-tenant-id（缺 x-tenant-id 时决策端点 400 missing_tenant）；其余业务头按需逐一 exact 追加。")
        add("max_request_body_bytes=1048576（1MiB）仅随 body 转发生成，超限网关直接 413（= fail-closed）；需要更大请求体时在网关侧调大。")
        add("service_name 按惯例生成 <host>.static（静态/DNS 服务源命名），须与控制台服务源名一致；decisionEndpointUrl 的 scheme 不体现在配置中，https 端点需网关侧 TLS 支持或经内部反代。")
        add("锚点路由（GW-0 实测）：ext-auth 引用的服务源必须有至少一条引用它的路由（如 <服务源>-internal → /__uiam-internal），否则 Envoy cluster 不物化，所有请求 bad argument → 403。")
        add("FAIL_OPEN 风险（GW-0 实测）：控制台请求的插件 wasm 版本与镜像内置目录不齐时插件 404 → 静默放行；部署必须做「无 token 必须 401」冒烟。")
        add("deny 时 UIAM 响应 body 原样透传给客户端，其中含 decision_id（内部决策标识暴露，是否接受待 GW-1 评估）。")
    }
}

/** body 转发上限 1MiB：GW-0 实测超限网关直接 413（= fail-closed 语义），GW1-CONFIG 样稿同值。 */
private const val MAX_REQUEST_BODY_BYTES = 1_048_576
