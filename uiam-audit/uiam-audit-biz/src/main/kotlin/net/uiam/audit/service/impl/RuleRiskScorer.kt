package net.uiam.audit.service.impl

import org.springframework.stereotype.Component
import net.uiam.audit.service.RiskScore
import net.uiam.audit.service.RiskScoreHit
import net.uiam.audit.service.RiskScoreInput
import net.uiam.audit.service.RiskScorer

/**
 * 确定性规则评分器（risk-scorer-spi）：[RiskSignalEvaluator] 纯函数的 SPI 包装，
 * 唯一权威实现（authoritative = true）。评分语义零变化——输入输出与直接调用
 * 评估器一一对应；登录通道/连接器字段为未来规则扩展预留，当前规则不消费。
 *
 * @author UIAM Team
 * @since 2026-09-21
 */
@Component
class RuleRiskScorer : RiskScorer {

    override val id: String = "RULE"

    override val authoritative: Boolean = true

    override fun score(input: RiskScoreInput): RiskScore {
        val evaluation = RiskSignalEvaluator.evaluate(
            RiskSignalEvaluator.EvaluationInput(
                clientIp = input.clientIp,
                userAgent = input.userAgent,
                at = input.at,
                historySuccesses = input.historySuccesses,
                recentFailureCount = input.recentFailureCount,
                departing = input.departing,
            )
        )
        return RiskScore(
            score = evaluation.score,
            level = evaluation.level,
            hits = evaluation.hits.map { RiskScoreHit(it.code, it.weight, it.detail) },
            departing = evaluation.departing,
        )
    }
}
