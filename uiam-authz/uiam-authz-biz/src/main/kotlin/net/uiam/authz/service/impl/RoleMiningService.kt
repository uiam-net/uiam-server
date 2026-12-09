package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.ACTIVE
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.DORMANT
import net.uiam.authz.domain.enums.PermissionUsageStatusEnum.NEVER_USED
import net.uiam.authz.domain.resp.RolePermissionUsageRowResp
import net.uiam.authz.domain.resp.RoleSlimmingAnalysisResp
import net.uiam.authz.repository.RoleMiningRepository
import net.uiam.authz.repository.RoleMiningRepository.MatrixRow
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.Duration
import java.time.LocalDateTime

/**
 * 角色挖掘服务（role-mining S6）。
 *
 * 确定性矩阵（分页/全量）+ LLM 瘦身顾问。分类口径与仓储下推条件一致
 * （NEVER_USED=无使用行 / ACTIVE=last_used_at>=since / DORMANT=更早，同 S5），
 * 本类 [classify] 是唯一实现点（Resp 与 prompt digest 共用）。LLM 只解释建议，
 * 零写入；未配置 AI 时顾问端点 AI_NOT_CONFIGURED，矩阵端点不受影响。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
@Service
open class RoleMiningService(
    private val repository: RoleMiningRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties,
) {

    companion object {
        const val DEFAULT_WINDOW_DAYS = 30
        const val MAX_WINDOW_DAYS = 365

        /** LLM digest 行数上限（超出截断并置 truncated） */
        const val MAX_ROWS = 200
        const val MAX_MATRIX_PAGE_SIZE = 100L

        val DISCLAIMER =
            "分析由 AI 依据角色权限使用矩阵生成，仅供治理参考；使用按角色持有者归因" +
                "（多角色成员的使用会计入其每个角色），请人工确认后走赋权接口修改，系统不做任何自动变更"
        const val STATUS_GENERATED = "GENERATED"
    }

    private val logger = LoggerFactory.getLogger(RoleMiningService::class.java)

    /** 分页查询角色权限使用矩阵（status 筛选 SQL 下推，分页正确） */
    fun pageMatrix(
        tenantId: Long,
        days: Int?,
        status: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<RolePermissionUsageRowResp> {
        val windowDays = clampDays(days)
        val since = LocalDateTime.now().minusDays(windowDays.toLong())
        val statusEnum = parseStatus(status)
        val page = repository.pagePermissionUsageMatrix(
            tenantId, since, statusEnum,
            pageNum, pageSize.coerceAtMost(MAX_MATRIX_PAGE_SIZE),
        )
        return PageResult.of(
            page.data.map { it.toResp(since) },
            page.pagination.total,
            pageNum,
            pageSize.coerceAtMost(MAX_MATRIX_PAGE_SIZE),
        )
    }

    /** LLM 瘦身分析（当前租户；矩阵截断到 MAX_ROWS） */
    fun slimmingAnalysis(tenantId: Long, days: Int?): RoleSlimmingAnalysisResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）",
        )
        val windowDays = clampDays(days)
        val since = LocalDateTime.now().minusDays(windowDays.toLong())

        val allRows = repository.listPermissionUsageMatrix(tenantId, since)
        throwError(
            should = allRows.isEmpty(),
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "当前租户没有绑定权限的角色矩阵数据（先在权限上维护端点绑定，并等待使用观察窗积累）",
        )
        val truncated = allRows.size > MAX_ROWS
        val rows = allRows.take(MAX_ROWS)

        val digests = rows.map { it.toDigest(since) }
        val validRoleCodes = digests.map { it.roleCode }.toSet()
        val rolePermissionCodes = digests.groupBy({ it.roleCode }, { it.permissionCode })
            .mapValues { (_, codes) -> codes.toSet() }

        val parsed = completeWithRetry(digests, validRoleCodes, rolePermissionCodes)
        val rolesByCode = rows.groupBy { it.roleCode }.mapValues { (_, group) -> group.first() }
        // 状态按（角色, 权限）作用域查找：同一权限码在不同角色下使用状态可能不同
        val statusByRole = digests.groupBy { it.roleCode }
            .mapValues { (_, group) -> group.associate { it.permissionCode to it.usageStatus } }

        return RoleSlimmingAnalysisResp(
            windowDays = windowDays,
            consideredRoles = validRoleCodes.size,
            consideredRows = rows.size,
            truncated = truncated,
            summary = parsed.summary,
            recommendations = parsed.recommendations.map { rec ->
                val first = rolesByCode[rec.roleCode]
                val statusByCode = statusByRole[rec.roleCode].orEmpty()
                val unused = rec.unusedCodes.filter { statusByCode[it] == NEVER_USED.code }
                val borderline = rec.borderlineCodes.filter { statusByCode[it] == DORMANT.code }
                // 状态过滤后无未使用证据的 TRIM 降级 KEEP（与 SYSTEM 规则"TRIM 当且仅当存在 never_used"一致）
                val verdict = if (rec.verdict == "TRIM" && unused.isEmpty()) "KEEP" else rec.verdict
                RoleSlimmingAnalysisResp.RoleSlimmingRecommendation(
                    roleUuid = first?.roleUuid,
                    roleCode = rec.roleCode,
                    roleName = first?.roleName,
                    holderCount = first?.holderCount ?: 0,
                    verdict = verdict,
                    unusedPermissions = unused.map { code ->
                        RoleSlimmingAnalysisResp.PermissionBrief(code, displayName(rows, code))
                    },
                    borderlinePermissions = borderline.map { code ->
                        RoleSlimmingAnalysisResp.PermissionBrief(code, displayName(rows, code))
                    },
                    rationale = rec.rationale,
                )
            },
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED,
        )
    }

    /** 分类口径（S5 同款；Resp 与 prompt digest 共用，禁止再写第二份） */
    internal fun classify(totalUseCount: Long, lastUsedAt: LocalDateTime?, since: LocalDateTime): PermissionUsageStatusEnum =
        when {
            totalUseCount <= 0L -> NEVER_USED
            lastUsedAt?.let { !it.isBefore(since) } == true -> ACTIVE
            else -> DORMANT
        }

    private fun displayName(rows: List<MatrixRow>, code: String): String =
        rows.firstOrNull { it.permissionCode == code }?.permissionName ?: code

    private fun completeWithRetry(
        digests: List<RoleSlimmingPromptBuilder.DigestRow>,
        validRoleCodes: Set<String>,
        rolePermissionCodes: Map<String, Set<String>>,
    ): RoleSlimmingParser.ParsedAnalysis {
        try {
            return complete(digests, validRoleCodes, rolePermissionCodes)
        } catch (first: Exception) {
            logger.info("角色瘦身分析生成失败，重试 1 次: {}", first.message)
            try {
                return complete(digests, validRoleCodes, rolePermissionCodes)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "角色瘦身分析生成失败: ${second.message}")
            }
        }
    }

    private fun complete(
        digests: List<RoleSlimmingPromptBuilder.DigestRow>,
        validRoleCodes: Set<String>,
        rolePermissionCodes: Map<String, Set<String>>,
    ): RoleSlimmingParser.ParsedAnalysis {
        val response = llmChatClient.complete(
            LlmChatRequest(
                system = RoleSlimmingPromptBuilder.SYSTEM_PROMPT,
                user = RoleSlimmingPromptBuilder.buildUserPrompt(digests),
            )
        )
        return RoleSlimmingParser.parse(response.content, validRoleCodes, rolePermissionCodes)
    }

    private fun clampDays(days: Int?): Int = (days ?: DEFAULT_WINDOW_DAYS).coerceIn(1, MAX_WINDOW_DAYS)

    private fun parseStatus(status: String?): PermissionUsageStatusEnum? =
        status?.takeIf { it.isNotBlank() }?.let {
            PermissionUsageStatusEnum.fromCode(it.trim().uppercase())
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的使用状态筛选: %s", it)
        }

    private fun MatrixRow.toResp(since: LocalDateTime): RolePermissionUsageRowResp = RolePermissionUsageRowResp(
        roleUuid = roleUuid,
        roleCode = roleCode,
        roleName = roleName,
        holderCount = holderCount,
        permissionUuid = permissionUuid,
        permissionCode = permissionCode,
        permissionName = permissionName,
        method = method,
        path = path,
        totalUseCount = totalUseCount,
        memberCount = memberCount,
        activeMemberCount = activeMemberCount,
        lastUsedAt = lastUsedAt,
        usageStatus = classify(totalUseCount, lastUsedAt, since).code,
    )

    private fun MatrixRow.toDigest(since: LocalDateTime): RoleSlimmingPromptBuilder.DigestRow {
        val status = classify(totalUseCount, lastUsedAt, since)
        return RoleSlimmingPromptBuilder.DigestRow(
            roleCode = roleCode,
            roleName = roleName,
            holderCount = holderCount,
            permissionCode = permissionCode,
            permissionName = permissionName,
            method = method,
            path = path,
            usageStatus = status.code,
            totalUseCount = totalUseCount,
            memberCount = memberCount,
            activeMemberCount = activeMemberCount,
            lastUsedDaysAgo = lastUsedAt?.let { Duration.between(it, LocalDateTime.now()).toDays() },
        )
    }
}
