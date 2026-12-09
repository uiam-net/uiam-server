package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.req.UserActivityDigestReq
import net.uiam.audit.domain.resp.UserActivityDigestResp
import net.uiam.audit.search.AuditLogRsqlFilterAdapter
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import java.time.LocalDateTime
import java.time.temporal.ChronoUnit

/**
 * 用户行为活动基线解读服务（activity-digest P14，只读不落库）。
 *
 * 当前窗口 vs 基线窗口（该用户自身历史）的确定性行为统计对比 →
 * LLM 生成中文偏离解读。查询条件只由服务端数据（username 来自注册表）
 * 拼装，不含任何用户/LLM 输入；统计与叙述同屏可互相校验。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class UserActivityDigestService(
    private val membershipRepository: MembershipRepository,
    private val auditLogService: IAuditLogService,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(UserActivityDigestService::class.java)

    open fun digest(req: UserActivityDigestReq): UserActivityDigestResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val tenantId = RequestContext.requireTenantId()
        val membership = membershipRepository.findMembershipByUuid(req.userId)
            ?.takeIf { it.tenantId == tenantId }
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员不存在")
        val username = membership.username?.takeIf { it.isNotBlank() }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员缺少用户名，无法检索行为流水")
        val baselineDays = (req.baselineDays ?: DEFAULT_BASELINE_DAYS).coerceIn(MIN_BASELINE_DAYS, MAX_BASELINE_DAYS)
        val currentDays = (req.currentDays ?: DEFAULT_CURRENT_DAYS).coerceIn(MIN_CURRENT_DAYS, MAX_CURRENT_DAYS)

        val now = LocalDateTime.now().truncatedTo(ChronoUnit.SECONDS)
        val currentStart = now.minusDays(currentDays.toLong())
        val baselineStart = now.minusDays(currentDays.toLong() + baselineDays.toLong())

        val safeUsername = username.filter { it.isLetterOrDigit() || it == '.' || it == '_' || it == '-' || it == '@' }
        val current = queryWindow(safeUsername, currentStart, now)
        val baseline = queryWindow(safeUsername, baselineStart, currentStart)

        val currentStats = aggregate(current.second, current.first)
        val baselineStats = aggregate(baseline.second, baseline.first)
        val baselineEmpty = baseline.second.isEmpty()

        val userPrompt = UserActivityDigestPromptBuilder.buildUserPrompt(
            UserActivityDigestPromptBuilder.DigestFacts(
                displayName = membership.displayName.orEmpty(),
                baselineDays = baselineDays,
                currentDays = currentDays,
                baseline = toFacts(baselineStats),
                current = toFacts(currentStats),
                baselineEmpty = baselineEmpty
            )
        )
        val narrative = completeWithRetry(userPrompt)
        logger.info(
            "用户行为基线解读生成完成: tenantId={}, membershipUuid={}, baseline={}, current={}",
            tenantId, req.userId, baseline.second.size, current.second.size
        )
        return UserActivityDigestResp(
            userId = membership.uuid.orEmpty(),
            username = username,
            displayName = membership.displayName,
            baselineDays = baselineDays,
            currentDays = currentDays,
            baseline = baselineStats,
            current = currentStats,
            currentConsidered = current.second.size,
            currentTruncated = current.first > MAX_CONSIDERED,
            baselineConsidered = baseline.second.size,
            baselineTruncated = baseline.first > MAX_CONSIDERED,
            findings = narrative.findings,
            riskItems = narrative.riskItems,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    /** 单窗口查询（RSQL 仅由服务端数据拼装；时间窗服务端计算），返回 (total, rows) */
    private fun queryWindow(username: String, start: LocalDateTime, end: LocalDateTime): Pair<Long, List<AuditLogEntity>> {
        val rsql = "username=='$username' and created_at=ge=$start and created_at=lt=$end"
        val extra = AuditLogRsqlFilterAdapter.parse(rsql) { null }
        val page = auditLogService.queryPageByFilter(
            tenantCode = RequestContext.getTenantCode().ifBlank { null },
            extraCondition = extra,
            orderBy = AuditLogRsqlFilterAdapter.sort(null),
            pageNum = 1,
            pageSize = MAX_CONSIDERED
        )
        return page.pagination.total to page.data
    }

    private fun aggregate(rows: List<AuditLogEntity>, total: Long): UserActivityDigestResp.WindowStats {
        val success = rows.count { it.result == "SUCCESS" }
        val failure = rows.count { it.result == "FAILURE" }
        // 深夜口径：本地时区 22:00-06:00（含 0-5 点与 23 点）
        val offHours = rows.count { row ->
            row.createdAt?.hour?.let { it >= OFF_HOURS_START || it < OFF_HOURS_END } == true
        }
        val distinctModules = rows.mapNotNull { it.module }.distinct().size
        val distinctIps = rows.mapNotNull { it.clientIp }.distinct().size
        val topActions = rows.groupingBy { it.action.orEmpty() }.eachCount().toList()
            .sortedByDescending { it.second }.take(MAX_TOP).map {
                UserActivityDigestResp.ActionCount(action = it.first, count = it.second)
            }
        val topModules = rows.groupingBy { it.module.orEmpty() }.eachCount().toList()
            .sortedByDescending { it.second }.take(MAX_TOP).map {
                UserActivityDigestResp.ModuleCount(module = it.first, count = it.second)
            }
        return UserActivityDigestResp.WindowStats(
            totalActions = total,
            successCount = success,
            failureCount = failure,
            failureRate = if (rows.isEmpty()) null else failure.toDouble() / rows.size,
            distinctModules = distinctModules,
            distinctIps = distinctIps,
            offHoursCount = offHours,
            topActions = topActions,
            topModules = topModules
        )
    }

    private fun toFacts(w: UserActivityDigestResp.WindowStats) = UserActivityDigestPromptBuilder.WindowFacts(
        totalActions = w.totalActions,
        successCount = w.successCount,
        failureCount = w.failureCount,
        failureRate = w.failureRate,
        distinctModules = w.distinctModules,
        distinctIps = w.distinctIps,
        offHoursCount = w.offHoursCount,
        topActions = w.topActions.map { it.action to it.count },
        topModules = w.topModules.map { it.module to it.count }
    )

    private fun completeWithRetry(userPrompt: String): UserActivityDigestParser.DigestNarrative {
        try {
            return complete(userPrompt)
        } catch (first: Exception) {
            logger.info("用户行为基线解读生成失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "用户行为基线解读生成失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String): UserActivityDigestParser.DigestNarrative {
        val response = llmChatClient.complete(
            LlmChatRequest(system = UserActivityDigestPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return UserActivityDigestParser.parse(response.content)
    }

    companion object {
        const val DEFAULT_BASELINE_DAYS = 30
        const val MIN_BASELINE_DAYS = 7
        const val MAX_BASELINE_DAYS = 90

        const val DEFAULT_CURRENT_DAYS = 7
        const val MIN_CURRENT_DAYS = 1
        const val MAX_CURRENT_DAYS = 30

        /** 单窗口聚合行数上限（超出 truncated 标记） */
        const val MAX_CONSIDERED = 1000

        /** 深夜时段起点（含） */
        const val OFF_HOURS_START = 22

        /** 深夜时段终点（不含） */
        const val OFF_HOURS_END = 6

        /** 高频清单条数上限 */
        const val MAX_TOP = 5

        const val DISCLAIMER = "本解读由 AI 依据审计流水双窗口统计生成，数字以 metrics 为准，仅供安全运营参考，不构成处置决策"

        const val STATUS_GENERATED = "GENERATED"
    }
}
