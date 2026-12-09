package net.uiam.agent.controller.federation

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.beans.factory.annotation.Value
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RestController

/**
 * OpenID Shared Signals Framework (SSF / CAEP) 发现端点（ADR-6）。
 */
@RestController
@Tag(name = "SSF / CAEP Discovery", description = "OpenID SSF/CAEP 持续风险信号发现文档")
class SsfDiscoveryController(
    @Value("\${uiam.oauth2.issuer-url:\${uiam.oidc.issuer:http://localhost:8081}}")
    private val issuer: String = "http://localhost:8081"
) {

    @GetMapping("/.well-known/ssf-configuration")
    @Operation(summary = "获取 SSF/CAEP 发现配置")
    fun ssfConfiguration(): Map<String, Any> {
        val base = issuer.trimEnd('/')
        return mapOf(
            "issuer" to base,
            "jwks_uri" to "$base/oidc/jwks",
            "delivery_methods_supported" to listOf(
                "https://schemas.openid.net/secevent/risc/delivery-method/push"
            ),
            "events_supported" to listOf(
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
                "https://schemas.openid.net/secevent/caep/event-type/credential-change",
                "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change"
            ),
            "critical_subject_members" to listOf("format", "id")
        )
    }
}
