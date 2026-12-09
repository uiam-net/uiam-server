package net.uiam.gateway.domain

import net.uiam.gateway.api.UiIamDecisionHeaders
import kotlin.test.Test
import kotlin.test.assertEquals

class GatewayDtosTest {

    private fun req(injectHeaders: List<String>?) = GenerateGatewayConfigReq(
        decisionEndpointUrl = "http://uiam:8081/v1/decisions",
        issuerUrl = "http://localhost:8081",
        jwksUri = "http://localhost:8081/oidc/jwks",
        injectHeaders = injectHeaders,
        routes = listOf(
            GatewayRouteReq(
                name = "mcp-demo", pathPrefix = "/mcp-demo",
                upstreamService = "mcp-demo-backend", upstreamPort = 80,
                resourceIndicator = "orders-mcp", toolLevelDecision = true,
            )
        ),
    )

    @Test
    fun `injectHeaders null or empty falls back to ALL decision headers`() {
        // 评审修复覆盖：空列表与 null 同走 takeIf 回落，白名单不允许被清空
        assertEquals(UiIamDecisionHeaders.ALL, req(injectHeaders = null).toModel().injectHeaders)
        assertEquals(UiIamDecisionHeaders.ALL, req(injectHeaders = emptyList()).toModel().injectHeaders)
    }

    @Test
    fun `explicit injectHeaders pass through preserving order`() {
        val explicit = listOf(UiIamDecisionHeaders.DECISION_ID, UiIamDecisionHeaders.TENANT)
        assertEquals(explicit, req(injectHeaders = explicit).toModel().injectHeaders)
    }
}
