package net.uiam.agent.controller.gateway

import org.slf4j.LoggerFactory
import org.springframework.http.ResponseEntity
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.security.DecisionProperties
import net.uiam.agent.service.decision.DecisionInput
import net.uiam.agent.service.decision.DecisionService

/**
 * 网关决策端点（POST /v1/decisions，spec §5）——ext_authz 语义的 HTTP 面。
 *
 * 契约对象是网关（Higress forward_auth）而非前端：HTTP 状态码即决策
 * （200 = allow，401/403 = deny），body 仅为排障信息（显式偏离
 * GlobalExceptionHandler 的业务异常格式，spec §5.3）。
 *
 * - `props.enabled == false` → 404（配置关闭即下线）。
 * - 决策链路任何异常一律 fail-closed 500（spec §9），不向 GlobalExceptionHandler 冒泡。
 * - deny body 的 error 固定 "permission_denied"（401 时亦然，网关只消费状态码）。
 * - UUID-only 契约：body/注入头无雪花 Long id。
 */
@RestController
class DecisionController(
    private val decisionService: DecisionService,
    private val props: DecisionProperties
) {
    private val logger = LoggerFactory.getLogger(DecisionController::class.java)

    @PostMapping("/v1/decisions")
    fun decide(
        @RequestHeader(value = "x-envoy-original-path", required = false) originalPath: String?,
        @RequestHeader(value = "x-envoy-original-method", required = false) originalMethod: String?,
        @RequestHeader(value = "x-uiam-resource", required = false) resource: String?,
        @RequestHeader(value = "X-Execution-Mandate", required = false) mandateToken: String?,
        @RequestHeader(value = "X-Biz-Ref", required = false) bizRef: String?,
        @RequestBody(required = false) body: String?
    ): ResponseEntity<Map<String, Any?>> {
        if (!props.enabled) return ResponseEntity.notFound().build()

        val result = try {
            decisionService.decide(
                DecisionInput(
                    originalPath = originalPath ?: "/",
                    originalMethod = originalMethod ?: "GET",
                    resourceHeader = resource,
                    body = body,
                    mandateToken = mandateToken,
                    bizRef = bizRef
                )
            )
        } catch (e: Exception) {
            // fail-closed：决策链路任何意外都不放行（spec §9）
            logger.error("decision pipeline error", e)
            return ResponseEntity.status(500)
                .body(mapOf("error" to "internal_error", "reason" to "INTERNAL_ERROR"))
        }

        val status = if (result.allowed) 200 else result.httpStatus
        val response = ResponseEntity.status(status)
        result.injectHeaders.forEach { (k, v) -> response.header(k, v) }
        result.remediationData["retry_after_seconds"]?.toString()?.let { response.header("Retry-After", it) }
        return response.body(
            if (result.allowed) buildMap {
                put("decision_id", result.decisionId)
                if (result.obligations.isNotEmpty()) put("obligations", result.obligations)
            }
            else buildMap {
                put("error", "permission_denied")
                put("reason", result.reason)
                put("decision_id", result.decisionId)
                result.tool?.let { put("tool", it) }
                result.remediation?.let { put("remediation", it) }
                if (result.remediationData.isNotEmpty()) put("remediation_data", result.remediationData)
            }
        )
    }
}
