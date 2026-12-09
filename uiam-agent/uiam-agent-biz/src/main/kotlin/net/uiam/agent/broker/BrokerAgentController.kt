package net.uiam.agent.broker

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController

/**
 * 托管型数字员工（PLATFORM_HOSTED）Broker 同步端点（Batch 2A）。
 *
 * 仅允许开启了 `agent_broker_policy.enabled=true` 的受信任编排平台 M2M Client 调用，
 * 用于在租户内幂等登记/更新/退役平台托管的数字员工（如外部编排平台 ExpertPreset / Workflow）。
 */
@RestController
@RequestMapping("/v1/broker/agents")
@Tag(name = "Broker Hosted Agents", description = "平台托管型数字员工（PLATFORM_HOSTED）幂等同步与退役端点")
class BrokerAgentController(
    private val brokerAgentService: BrokerAgentService
) {

    @PutMapping("/{externalAgentId}")
    @Operation(summary = "幂等创建或更新平台托管型数字员工（遵守只严不宽同步护栏）")
    fun upsert(
        @PathVariable("externalAgentId") externalAgentId: String,
        @Valid @RequestBody req: BrokerAgentUpsertReq
    ): BrokerAgentResp = brokerAgentService.upsert(externalAgentId, req)

    @GetMapping("/{externalAgentId}")
    @Operation(summary = "查询平台托管型数字员工当前治理状态与自主度")
    fun get(
        @PathVariable("externalAgentId") externalAgentId: String
    ): BrokerAgentResp = brokerAgentService.get(externalAgentId)

    @PostMapping("/{externalAgentId}/retire")
    @Operation(summary = "退役归档平台托管型数字员工并触发 CAEP 断流")
    fun retire(
        @PathVariable("externalAgentId") externalAgentId: String
    ): BrokerAgentRetireResp = brokerAgentService.retire(externalAgentId)
}
