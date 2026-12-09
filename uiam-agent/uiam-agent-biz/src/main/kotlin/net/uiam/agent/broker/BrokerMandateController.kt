package net.uiam.agent.broker

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import jakarta.validation.constraints.NotBlank
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.agent.approval.service.MandateExchangeCodeStore
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.time.OffsetDateTime

data class BrokerMandateExchangeReq(
    @field:NotBlank(message = "code 不能为空")
    val code: String = ""
)

data class BrokerMandateExchangeResp(
    val approvalId: String,
    val mandateToken: String,
    val mandateExpiresAt: OffsetDateTime,
    val toolName: String,
    val actionArgsHash: String
)

/**
 * Broker 一次性审批回调 Mandate 换取端点（Batch 2B）。
 *
 * 审批通过后 `agent.approval.decided` Webhook 只携带 60s 单次有效的 `mandate_exchange_code`；
 * 受信任 Broker 凭自身 M2M 凭证调本端点原子换取明文 `mandate_token`，防止 Webhook 载荷/日志泄票。
 */
@RestController
@RequestMapping("/v1/broker/mandates")
@Tag(name = "Broker Mandate Exchange", description = "受信任编排 Broker 凭回调换取码原子领取一次性 Execution Mandate")
class BrokerMandateController(
    private val brokerAgentService: BrokerAgentService,
    private val mandateExchangeCodeStore: MandateExchangeCodeStore
) {

    @PostMapping("/exchange")
    @Operation(summary = "原子消费 mandate_exchange_code 换取 Execution Mandate")
    fun exchange(@Valid @RequestBody req: BrokerMandateExchangeReq): BrokerMandateExchangeResp {
        val tenantId = RequestContext.requireTenantId()
        brokerAgentService.requireVerifiedBroker()
        val stored = mandateExchangeCodeStore.consumeExchangeCode(tenantId, req.code)
            ?: throwError(ErrorCodeEnum.AGENT_APPROVAL_STATE_INVALID, "mandate_exchange_code 无效或已过期")
        return BrokerMandateExchangeResp(
            approvalId = stored.approvalId,
            mandateToken = stored.mandateToken,
            mandateExpiresAt = mandateExchangeCodeStore.toOffsetDateTime(stored.mandateExpiresAtEpoch),
            toolName = stored.toolName,
            actionArgsHash = stored.actionArgsHash
        )
    }
}
