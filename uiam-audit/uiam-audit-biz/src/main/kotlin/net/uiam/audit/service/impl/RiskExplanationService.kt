package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.domain.resp.RiskExplanationResp
import net.uiam.audit.repository.RiskProfileRepository
import net.uiam.audit.repository.SecurityAlertRepository
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.repository.MembershipRepository
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime

/**
 * 风险解释服务（employee-risk-profiling P16，只读不落库）。
 *
 * "规则打分、LLM 解释"分工的落地：分数与信号由确定性引擎产出（见
 * [RiskSignalEvaluator]），本服务把信号/标签/告警装配为可读解释。
 * LLM 未配置（uiam.ai.llm.enabled=false）时走纯模板，[RiskExplanationResp.source]
 * 区分来源。免责声明随响应返回——解释供调查参考，非处置依据。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Service
open class RiskExplanationService(
    private val riskProfileService: RiskProfileService,
    private val riskProfileRepository: RiskProfileRepository,
    private val securityAlertRepository: SecurityAlertRepository,
    private val membershipRepository: MembershipRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(RiskExplanationService::class.java)

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    open fun explain(profileUuid: String): RiskExplanationResp {
        val tenantId = RequestContext.requireTenantId()
        val profile = riskProfileService.getByUuid(profileUuid)
        val view = riskProfileService.effectiveView(profile)
        val labels = riskProfileService.listActiveLabels(tenantId, profile.membershipId)
        val membership = membershipRepository.findMembershipById(profile.membershipId)
        val recentAlerts = securityAlertRepository
            .listRecentSince(tenantId, OffsetDateTime.now().minusDays(ALERT_LOOKBACK_DAYS), ALERT_SAMPLE_LIMIT)
            .filter { it.identityId == profile.membershipId }

        // 因子 = 信号 + 标签（去重：信号代码与标签代码同源）
        val factors = buildFactors(view.signals, labels)
        val template = buildTemplate(
            memberId = membership?.uuid.orEmpty(),
            username = profile.username ?: membership?.username,
            view = view,
            labels = labels,
            alertCount = recentAlerts.size,
            factors = factors
        )

        if (!llmProperties.enabled || llmProperties.apiKey.isBlank()) {
            return template
        }
        return try {
            refineWithLlm(profileUuid, profile.username, view, factors, template)
        } catch (e: Exception) {
            logger.info("风险解释 LLM 生成失败，回退模板: {}", e.message)
            template
        }
    }

    private fun buildFactors(
        signals: List<RiskProfileService.StoredSignal>,
        labels: List<net.uiam.audit.domain.entity.RiskLabelEntity>
    ): List<RiskExplanationResp.Factor> {
        val factorByCode = linkedMapOf<String, RiskExplanationResp.Factor>()
        for (signal in signals) {
            factorByCode[signal.code] = RiskExplanationResp.Factor(
                code = signal.code,
                label = labelOf(signal.code),
                detail = signal.detail
            )
        }
        for (label in labels) {
            val existing = factorByCode[label.labelCode]
            val detail = listOfNotNull(existing?.detail, label.reason)
                .filter { !it.isNullOrBlank() }
                .distinct()
                .joinToString("；")
            factorByCode[label.labelCode] = RiskExplanationResp.Factor(
                code = label.labelCode,
                label = labelOf(label.labelCode),
                detail = detail.ifBlank { null }
            )
        }
        return factorByCode.values.toList()
    }

    private fun buildTemplate(
        memberId: String,
        username: String?,
        view: RiskProfileService.EffectiveView,
        labels: List<net.uiam.audit.domain.entity.RiskLabelEntity>,
        alertCount: Int,
        factors: List<RiskExplanationResp.Factor>
    ): RiskExplanationResp {
        val signalText = if (factors.isEmpty()) {
            "当前无命中风险信号"
        } else {
            factors.joinToString("；") { "${it.label}${it.detail?.let { d -> "（$d）" } ?: ""}" }
        }
        val summary = "该成员当前风险分 ${view.score}（${view.level}）。依据系统记录：$signalText。" +
            "近 ${ALERT_LOOKBACK_DAYS} 天关联安全告警 $alertCount 条。" +
            if (view.departing) "该成员处于离职监控窗口，行为信号按加倍权重计分。" else ""

        val recommendations = mutableListOf<String>()
        if (factors.any { it.code == MemberRiskLabelEnum.TOXIC_PERMISSIONS.code }) {
            recommendations += "复核该成员的权限组合，按最小权限原则拆分互斥职责"
        }
        if (factors.any { it.code == MemberRiskLabelEnum.HIGH_PRIVILEGE.code }) {
            recommendations += "评估是否确需全量权限范围角色，考虑收敛为按需授权"
        }
        if (view.departing) {
            recommendations += "已处于离职窗口：按离职交接清单核对角色/API Key/负责部门，关注数据外带"
        }
        if (factors.any { it.code == MemberRiskLabelEnum.MULTIPLE_FAILURES.code }) {
            recommendations += "连续登录失败：确认是否本人在操作，必要时重置凭证"
        }
        if (factors.any { it.code == MemberRiskLabelEnum.NEW_IP.code || it.code == MemberRiskLabelEnum.UNFAMILIAR_DEVICE.code }) {
            recommendations += "核实新 IP/陌生设备是否为本人常用环境"
        }
        if (recommendations.isEmpty()) {
            recommendations += "当前无异常信号，保持常规监控即可"
        }

        return RiskExplanationResp(
            memberId = memberId,
            username = username,
            riskLevel = view.level,
            currentScore = view.score,
            summary = summary,
            factors = factors,
            recommendations = recommendations.take(5),
            source = SOURCE_TEMPLATE,
            disclaimer = DISCLAIMER
        )
    }

    private fun refineWithLlm(
        profileUuid: String,
        username: String?,
        view: RiskProfileService.EffectiveView,
        factors: List<RiskExplanationResp.Factor>,
        template: RiskExplanationResp
    ): RiskExplanationResp {
        val facts = buildString {
            appendLine("成员：${username ?: "未知"}（画像 $profileUuid）")
            appendLine("风险分：${view.score}（${view.level}）")
            appendLine("信号与标签：")
            factors.forEach { appendLine("- ${it.code} ${it.label}：${it.detail ?: "无明细"}") }
            appendLine("离职窗口内：${view.departing}")
        }
        val response = llmChatClient.complete(
            LlmChatRequest(
                system = "你是企业 IAM 的安全分析助手。基于给定的确定性规则引擎输出，用中文生成风险解释。" +
                    "客观描述系统记录，不做指控性推断，不编造记录之外的事实。" +
                    "输出 JSON：{\"summary\": \"3-4 句解释\", \"recommendations\": [\"建议1\", \"建议2\"]}",
                user = facts
            )
        )
        val summary = try {
            jsonMapper.readTree(response.content).get("summary")?.asText()
        } catch (e: Exception) {
            null
        }
        val recommendations = try {
            val arr = jsonMapper.readTree(response.content).get("recommendations")
            arr?.let { node -> (0 until node.size()).mapNotNull { node[it]?.asText() } }
        } catch (e: Exception) {
            null
        }
        return template.copy(
            summary = summary?.takeIf { it.isNotBlank() } ?: template.summary,
            recommendations = recommendations?.takeIf { it.isNotEmpty() }?.take(5) ?: template.recommendations,
            source = SOURCE_LLM
        )
    }

    private fun labelOf(code: String): String =
        MemberRiskLabelEnum.fromCode(code)?.description ?: code

    companion object {
        const val SOURCE_LLM = "LLM"
        const val SOURCE_TEMPLATE = "TEMPLATE"

        const val ALERT_LOOKBACK_DAYS = 30L

        /** 近因告警取样上限（内存过滤 identityId，够用且免加仓储查询） */
        const val ALERT_SAMPLE_LIMIT = 200

        const val DISCLAIMER = "解释由系统依据规则引擎输出与告警记录生成（可能经 LLM 润色），供调查参考，非处置依据"
    }
}
