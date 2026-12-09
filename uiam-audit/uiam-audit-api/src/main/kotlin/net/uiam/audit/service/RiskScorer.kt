package net.uiam.audit.service

import java.time.OffsetDateTime

/**
 * 登录风险评分 SPI（risk-scorer-spi）。
 *
 * 沿 [LoginAttemptQueryPort] 的跨模块桥接惯例：接口定义在消费方 api 模块，
 * 实现放持有评分逻辑的模块（audit-biz 的 RuleRiskScorer 包装确定性规则
 * 评估器 RiskSignalEvaluator，是唯一权威实现）。
 *
 * 红线（沿 RiskSignalEvaluator 的既定决策）：**权威风险分只来自规则/ML
 * 确定性评分，不用 LLM 做权威决策**（不可解释、易注入）。本 SPI 允许并列
 * 挂载旁路评分器（模型分等），但其 `authoritative` 必须保持 false——结果仅
 * 记录用于对比验证（shadow），不进画像、不参与打标；待积累足够对比数据后
 * 再评估是否晋升。
 *
 * @author UIAM Team
 * @since 2026-09-21
 */
interface RiskScorer {

    /** 评分器标识（shadow 日志与治理用），如 "RULE"、"MODEL-XX" */
    val id: String

    /** 是否权威评分器：true 的实现至多注册一个，其结果入画像；false = shadow 旁路 */
    val authoritative: Boolean get() = false

    /**
     * 对一次登录事件评分。同步调用在事件消费链路上，实现必须无副作用、
     * 快速返回；外部调用的超时/降级由实现自身负责，抛错由消费方吸收。
     */
    fun score(input: RiskScoreInput): RiskScore
}

/**
 * 评分输入（内部模型，非 HTTP 契约）。
 */
data class RiskScoreInput(
    val tenantId: Long,
    val membershipId: Long,
    /** 本次登录 IP */
    val clientIp: String?,
    /** 本次登录 User-Agent */
    val userAgent: String?,
    /** 事件时间 */
    val at: OffsetDateTime,
    /** 历史成功登录流水（已过滤：窗口内、早于本次事件） */
    val historySuccesses: List<LoginAttemptSnapshot>,
    /** 15 分钟窗口内失败次数 */
    val recentFailureCount: Long,
    /** 是否处于离职监控窗口 */
    val departing: Boolean,
    /** 登录通道代码（LoginTypeEnum.code）；null = 账密登录 */
    val loginType: String? = null,
    /** 社交连接器类型（weapp/github…）；非社交为 null */
    val provider: String? = null,
)

/** 命中信号 */
data class RiskScoreHit(
    val code: String,
    val weight: Int,
    val detail: String,
)

/** 评分结果 */
data class RiskScore(
    /** 0-100 风险分 */
    val score: Int,
    /** LOW/MEDIUM/HIGH/CRITICAL */
    val level: String,
    val hits: List<RiskScoreHit>,
    val departing: Boolean,
)
