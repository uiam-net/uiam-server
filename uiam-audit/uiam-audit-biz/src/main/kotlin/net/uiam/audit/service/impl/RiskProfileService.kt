package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.audit.domain.entity.RiskLabelEntity
import net.uiam.audit.domain.entity.RiskProfileEntity
import net.uiam.audit.domain.enums.MemberRiskLabelEnum
import net.uiam.audit.repository.DepartureSignalRepository
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.audit.repository.RiskProfileRepository
import net.uiam.audit.search.RiskProfileRsqlFilterAdapter
import net.uiam.audit.service.LoginAttemptQueryPort
import net.uiam.audit.service.RiskScore
import net.uiam.audit.service.RiskScoreHit
import net.uiam.audit.service.RiskScoreInput
import net.uiam.audit.service.RiskScorer
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime

/**
 * 成员风险画像服务（employee-risk-profiling P16）。
 *
 * 职责：把登录风险信号（[RiskSignalEvaluator]）、离职窗口、权限类信号
 * 合并到每成员一份的画像行上，并同步规则标签。要点：
 * - **打标签的对象是行为与权限状态，不是人本身**——这是安全画像与 HR
 *   画像的合规分界线（永不引入消息内容/情绪类信号）。
 * - 信号存储带 expiresAt：行为类 24h 自动衰减；权限类无过期、随重新评估刷新。
 *   展示侧 [effectiveView] 过滤过期信号并重算展示分，不做"读时写"。
 * - 存储的行为信号权重一律为**裸权重**，离职乘数在计算时统一施加
 *   （[computeScore]），保证登记/撤销离职信号后分数可重算。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Service
open class RiskProfileService(
    private val riskProfileRepository: RiskProfileRepository,
    private val riskLabelRepository: RiskLabelRepository,
    private val departureSignalRepository: DepartureSignalRepository,
    private val membershipRepository: MembershipRepository,
    private val loginAttemptQueryPort: LoginAttemptQueryPort,
    /** 评分器集合（risk-scorer-spi）：authoritative=true 的至多一个入画像，其余 shadow 仅记录 */
    private val scorers: List<RiskScorer> = emptyList()
) {

    private val logger = LoggerFactory.getLogger(RiskProfileService::class.java)

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    // ============================ 事件入口 ============================

    /**
     * 登录成功事件评分（LoginRiskScoringListener 调用；登录链路匿名无 RequestContext，
     * 租户谓词经 [runWithTenantId] 以事件租户为准）。任何异常由监听器 runCatching 吸收。
     */
    open fun applyLoginEvent(
        tenantId: Long,
        membershipId: Long,
        clientIp: String?,
        userAgent: String?,
        occurredAt: OffsetDateTime,
        loginType: String? = null,
        provider: String? = null
    ) {
        val membership = runWithTenantId(tenantId) { membershipRepository.findMembershipById(membershipId) }
            ?: return
        val username = membership.username ?: return
        val spaceId = membership.spaceId ?: 0L

        val departure = departureState(tenantId, membershipId)
        // 历史基线：仅取成功且严格早于本次事件的流水（本次登录已先行落 attempts 表）
        val history = loginAttemptQueryPort.listRecentByUsername(username, tenantId, HISTORY_LIMIT)
            .filter { it.success && it.attemptTime.isBefore(occurredAt.minusSeconds(1)) }
        val failureCount = loginAttemptQueryPort.countFailedSince(username, tenantId, occurredAt.minusMinutes(15))

        val evaluation = score(
            RiskScoreInput(
                tenantId = tenantId,
                membershipId = membershipId,
                clientIp = clientIp,
                userAgent = userAgent,
                at = occurredAt,
                historySuccesses = history,
                recentFailureCount = failureCount,
                departing = departure.inWindow,
                loginType = loginType,
                provider = provider
            )
        ) ?: return
        persistEvaluation(
            tenantId = tenantId,
            spaceId = spaceId,
            membershipId = membershipId,
            username = username,
            behavioralHits = evaluation.hits,
            at = occurredAt,
            hitLabelCodes = evaluation.hits.map { it.code }.toSet()
        )
    }

    /**
     * 账户锁定事件评分：失败连击强信号直接入画（AccountLockoutEvent 无 membership id，
     * 按 identifier 在租户内反查 username/邮箱/手机号）。
     */
    open fun applyLockoutEvent(tenantId: Long, identifier: String, failureCount: Int, occurredAt: OffsetDateTime) {
        val membership = runWithTenantId(tenantId) {
            membershipRepository.findMembershipByTenantAndUsername(tenantId, identifier)
                ?: membershipRepository.findMembershipByTenantAndEmail(tenantId, identifier)
                ?: membershipRepository.findMembershipByTenantAndPhone(tenantId, identifier)
        } ?: return
        val membershipId = membership.id ?: return

        val weight = minOf(RiskSignalEvaluator.WEIGHT_FAILURE_STREAK, failureCount * 5)
        val hit = RiskScoreHit(
            RiskSignalEvaluator.SIGNAL_MULTIPLE_FAILURES,
            weight,
            "锁定事件：窗口内失败登录 $failureCount 次"
        )
        persistEvaluation(
            tenantId = tenantId,
            spaceId = membership.spaceId ?: 0L,
            membershipId = membershipId,
            username = membership.username,
            behavioralHits = listOf(hit),
            at = occurredAt,
            hitLabelCodes = setOf(MemberRiskLabelEnum.MULTIPLE_FAILURES.code)
        )
    }

    // ============================ 权限类信号（Toxic 服务回调） ============================

    /**
     * 合并权限类信号（无过期，随评估刷新）并重算持久化分数。
     *
     * @param entries 空 = 撤销全部权限类信号（如角色被全部撤销且画像已存在时）
     */
    open fun mergePermissionSignals(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        username: String?,
        entries: List<PermissionSignal>
    ) {
        val profile = riskProfileRepository.findByTenantAndMembership(tenantId, membershipId)
        if (profile == null && entries.isEmpty()) {
            return
        }
        val kept = parseSignals(profile?.signals).filter { it.code !in PERMISSION_SIGNAL_CODES }
        val merged = kept + entries.map {
            StoredSignal(
                code = it.code, weight = it.weight, detail = it.detail,
                raisedAt = OffsetDateTime.now(), expiresAt = null
            )
        }
        writeProfile(tenantId, spaceId, membershipId, username, merged, OffsetDateTime.now())
    }

    /** 离职窗口变更后重算分数（乘数生效/失效），标签由 DepartureSignalService 同步 */
    open fun refreshDepartureWeight(tenantId: Long, membershipId: Long) {
        val profile = riskProfileRepository.findByTenantAndMembership(tenantId, membershipId) ?: return
        val fresh = parseSignals(profile.signals).filter { !expired(it) }
        writeProfile(tenantId, profile.spaceId, membershipId, profile.username, fresh, OffsetDateTime.now())
    }

    // ============================ 查询 ============================

    open fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<RiskProfileEntity> {
        val tenantId = RequestContext.getTenantId() ?: 0L
        val extra = listOfNotNull(
            RiskProfileRsqlFilterAdapter.parse(filter),
            RiskProfileRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return riskProfileRepository.pageByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = RiskProfileRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
    }

    open fun getByUuid(uuid: String): RiskProfileEntity =
        riskProfileRepository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "风险画像不存在")

    open fun listActiveLabels(tenantId: Long, membershipId: Long): List<RiskLabelEntity> =
        riskLabelRepository.listActiveByMembership(tenantId, membershipId)

    open fun listActiveLabelsByMembershipIds(
        tenantId: Long,
        membershipIds: Collection<Long>
    ): Map<Long, List<RiskLabelEntity>> =
        riskLabelRepository.listActiveByMembershipIds(tenantId, membershipIds)

    /**
     * 展示视角：过滤过期行为信号后重算分数与等级（不落库）。
     */
    open fun effectiveView(profile: RiskProfileEntity): EffectiveView {
        val signals = parseSignals(profile.signals).filter { !expired(it) }
        val departing = departureState(profile.tenantId, profile.membershipId).inWindow
        val behavioralSum = signals.filter { it.code !in PERMISSION_SIGNAL_CODES }.sumOf { it.weight }
        val permissionSum = signals.filter { it.code in PERMISSION_SIGNAL_CODES }.sumOf { it.weight }
        val score = computeScore(behavioralSum, permissionSum, departing)
        return EffectiveView(
            score = score,
            level = RiskSignalEvaluator.levelFor(score),
            signals = signals.sortedByDescending { it.raisedAt },
            departing = departing
        )
    }

    /** 展示视角结果 */
    data class EffectiveView(
        val score: Int,
        val level: String,
        val signals: List<StoredSignal>,
        val departing: Boolean
    )

    // ============================ 内部 ============================

    /**
     * 评分编排（risk-scorer-spi）：唯一权威评分器的结果入画像；shadow 评分器
     * 仅记录（runCatching，任何评分失败不影响主流程——沿监听器同款约定）。
     * 无权威评分器或权威评分失败时跳过本次行为评分（不落零分画像，避免误覆盖
     * 既有信号）。
     */
    private fun score(input: RiskScoreInput): RiskScore? {
        val primary = scorers.firstOrNull { it.authoritative } ?: run {
            logger.warn("无权威风险评分器（RULE 未装配），跳过行为评分: membershipId={}", input.membershipId)
            return null
        }
        val result = runCatching { primary.score(input) }
            .onFailure { logger.warn("权威风险评分器 {} 失败，跳过行为评分: {}", primary.id, it.message) }
            .getOrNull() ?: return null
        for (shadow in scorers.filter { !it.authoritative }) {
            runCatching { shadow.score(input) }
                .onSuccess {
                    logger.info(
                        "Shadow 风险评分 id={} score={} level={} hits={}",
                        shadow.id, it.score, it.level, it.hits.joinToString(",") { h -> h.code }
                    )
                }
                .onFailure { logger.warn("Shadow 风险评分器 {} 失败: {}", shadow.id, it.message) }
        }
        return result
    }

    private fun persistEvaluation(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        username: String?,
        behavioralHits: List<RiskScoreHit>,
        at: OffsetDateTime,
        hitLabelCodes: Set<String>
    ) {
        val profile = riskProfileRepository.findByTenantAndMembership(tenantId, membershipId)
        // 行为信号整批替换（每次评估都是对全部行为规则的完整重算），权限信号保留
        val permissionEntries = parseSignals(profile?.signals).filter { it.code in PERMISSION_SIGNAL_CODES }
        val merged = permissionEntries + behavioralHits.map {
            StoredSignal(
                code = it.code, weight = it.weight, detail = it.detail,
                raisedAt = at, expiresAt = at.plusHours(SIGNAL_TTL_HOURS)
            )
        }
        writeProfile(tenantId, spaceId, membershipId, username, merged, at)
        syncBehavioralLabels(tenantId, spaceId, membershipId, username, hitLabelCodes, behavioralHits)
    }

    /** 规则标签同步：命中挂标（刷新证据），未命中的行为类标签自动摘除 */
    private fun syncBehavioralLabels(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        username: String?,
        hitCodes: Set<String>,
        hits: List<RiskScoreHit>
    ) {
        for (code in BEHAVIORAL_LABEL_CODES) {
            val hit = hits.find { it.code == code }
            if (hit != null && code in hitCodes) {
                riskLabelRepository.upsertActive(
                    RiskLabelEntity(
                        tenantId = tenantId, spaceId = spaceId, membershipId = membershipId,
                        username = username, labelCode = code, source = SOURCE_RULE,
                        reason = hit.detail,
                        evidence = jsonMapper.writeValueAsString(mapOf("code" to hit.code, "detail" to hit.detail)),
                        active = true
                    )
                )
            } else {
                riskLabelRepository.deactivate(tenantId, membershipId, code)
            }
        }
    }

    private fun writeProfile(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        username: String?,
        signals: List<StoredSignal>,
        at: OffsetDateTime
    ) {
        val existing = riskProfileRepository.findByTenantAndMembership(tenantId, membershipId)
        val fresh = signals.filter { !expired(it) }
        val behavioralSum = fresh.filter { it.code !in PERMISSION_SIGNAL_CODES }.sumOf { it.weight }
        val permissionSum = fresh.filter { it.code in PERMISSION_SIGNAL_CODES }.sumOf { it.weight }
        val departing = departureState(tenantId, membershipId).inWindow
        val score = computeScore(behavioralSum, permissionSum, departing)

        val entity = existing ?: RiskProfileEntity(tenantId = tenantId, spaceId = spaceId, membershipId = membershipId)
        entity.username = username ?: entity.username
        entity.currentScore = score
        entity.riskLevel = RiskSignalEvaluator.levelFor(score)
        entity.signals = jsonMapper.writeValueAsString(signals)
        entity.lastEventAt = at
        entity.computedAt = at
        if (existing == null) {
            riskProfileRepository.insert(entity)
        } else {
            riskProfileRepository.update(entity)
        }
    }

    private fun departureState(tenantId: Long, membershipId: Long): DepartureState {
        val signal = departureSignalRepository.findByTenantAndMembership(tenantId, membershipId)
            ?: return DepartureState(false, null)
        val lwd = signal.lastWorkingDate ?: return DepartureState(false, null)
        val zoneOffset = OffsetDateTime.now().offset
        val expiresAt = lwd.plusDays(DEPARTURE_GRACE_DAYS).atTime(23, 59, 59).atOffset(zoneOffset)
        val inWindow = !OffsetDateTime.now().isAfter(expiresAt)
        return DepartureState(inWindow, if (inWindow) expiresAt else null)
    }

    private fun computeScore(behavioralSum: Int, permissionSum: Int, departing: Boolean): Int {
        val behavioral = behavioralSum * (if (departing) RiskSignalEvaluator.DEPARTURE_MULTIPLIER else 1)
        return (behavioral + permissionSum).coerceAtMost(100)
    }

    private fun parseSignals(json: String?): List<StoredSignal> {
        if (json.isNullOrBlank()) {
            return emptyList()
        }
        return try {
            jsonMapper.readValue(json, Array<StoredSignal>::class.java).toList()
        } catch (e: Exception) {
            logger.warn("风险画像信号 JSON 解析失败，按空处理: {}", e.message)
            emptyList()
        }
    }

    private fun expired(signal: StoredSignal): Boolean =
        signal.expiresAt?.isBefore(OffsetDateTime.now()) == true

    /** 离职窗口状态 */
    data class DepartureState(val inWindow: Boolean, val expiresAt: OffsetDateTime?)

    /** 权限类信号条目（ToxicPermissionCombinationService 产出） */
    data class PermissionSignal(val code: String, val weight: Int, val detail: String)

    /** 画像内存储的信号条目（signals JSON 元素） */
    data class StoredSignal(
        val code: String,
        val weight: Int,
        val detail: String? = null,
        val raisedAt: OffsetDateTime? = null,
        val expiresAt: OffsetDateTime? = null
    )

    companion object {
        const val SOURCE_RULE = "RULE"

        /** 行为类信号 TTL（小时） */
        const val SIGNAL_TTL_HOURS = 24L

        /** 离职窗口宽限期（最后工作日之后仍计窗口的天数） */
        const val DEPARTURE_GRACE_DAYS = 7L

        /** 历史流水取样上限 */
        const val HISTORY_LIMIT = 50

        val BEHAVIORAL_LABEL_CODES: Set<String> = setOf(
            RiskSignalEvaluator.SIGNAL_NEW_IP,
            RiskSignalEvaluator.SIGNAL_UNFAMILIAR_DEVICE,
            RiskSignalEvaluator.SIGNAL_OFF_HOURS_ACCESS,
            RiskSignalEvaluator.SIGNAL_MULTIPLE_FAILURES
        )

        val PERMISSION_SIGNAL_CODES: Set<String> = setOf(
            MemberRiskLabelEnum.TOXIC_PERMISSIONS.code,
            MemberRiskLabelEnum.HIGH_PRIVILEGE.code
        )

        /** 权限类信号权重 */
        const val WEIGHT_TOXIC_PERMISSIONS = 40
        const val WEIGHT_HIGH_PRIVILEGE = 15
    }
}
