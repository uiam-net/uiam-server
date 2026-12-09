package net.uiam.audit.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.audit.domain.enums.IdentityQueryIntentEnum
import net.uiam.audit.domain.resp.IdentityNaturalQueryResp
import net.uiam.audit.repository.RiskLabelRepository
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.ai.LlmChatClient
import net.uiam.core.ai.LlmChatRequest
import net.uiam.core.ai.LlmProperties
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import java.time.LocalDateTime
import java.time.OffsetDateTime

/**
 * 身份域自然语言查询服务（identity-nl-query P17，只读不落库）。
 *
 * LLM 只负责把自然语言问题翻译成受限查询意图与参数（解析层钳制，见
 * [IdentityNaturalQueryParser]）；结果行来自确定性查询（MembershipRepository
 * 反查 / sys_logs 登录聚合 / security_risk_labels 反查），与翻译参数同屏回传
 * 可互相校验。租户闸在 controller 解析后以 tenantId+tenantCode 传入，v1 只查
 * 当前租户（身份数据跨租户暴露面大于审计流水，不提供 system_admin 全局模式）。
 *
 * @author UIAM Team
 * @since 2026-09-12
 */
@Service
open class IdentityNaturalQueryService(
    private val auditLogService: IAuditLogService,
    private val membershipRepository: MembershipRepository,
    private val riskLabelRepository: RiskLabelRepository,
    private val llmChatClient: LlmChatClient,
    private val llmProperties: LlmProperties
) {

    private val logger = LoggerFactory.getLogger(IdentityNaturalQueryService::class.java)

    open fun answer(question: String, tenantId: Long, tenantCode: String): IdentityNaturalQueryResp {
        throwError(
            should = !llmProperties.enabled || llmProperties.apiKey.isBlank(),
            errorCode = ErrorCodeEnum.AI_NOT_CONFIGURED,
            "AI 生成未启用（uiam.ai.llm.enabled / api-key 未配置）"
        )
        val trimmed = question.trim()
        throwError(should = trimmed.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "问题不能为空")
        throwError(
            should = trimmed.length > MAX_QUESTION_LENGTH,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "问题长度不能超过 %d 个字符",
            MAX_QUESTION_LENGTH
        )

        val userPrompt = IdentityNaturalQueryPromptBuilder.buildUserPrompt(trimmed, OffsetDateTime.now().toString())
        val spec = completeWithRetry(userPrompt)

        // 意图无法映射，或关键词型意图缺关键词（无法模糊匹配）→ UNMAPPED，不报错
        val keywordMissing = spec.intent == IdentityQueryIntentEnum.ROLE_HOLDERS ||
            spec.intent == IdentityQueryIntentEnum.PERMISSION_HOLDERS
        if (spec.intent == null || (keywordMissing && spec.keyword.isNullOrBlank())) {
            logger.info("身份自然语言查询无法映射: tenantId={}, intent={}", tenantId, spec.intent?.code)
            return unmapped(trimmed, spec)
        }
        val intent = spec.intent

        val (total, results) = when (intent) {
            IdentityQueryIntentEnum.ROLE_HOLDERS -> roleHolders(requireNotNull(spec.keyword), spec.limit)
            IdentityQueryIntentEnum.PERMISSION_HOLDERS ->
                permissionHolders(requireNotNull(spec.keyword), spec.limit)
            IdentityQueryIntentEnum.DORMANT_MEMBERS -> dormantMembers(spec.days, tenantId, tenantCode, spec.limit)
            IdentityQueryIntentEnum.RISK_LABEL_MEMBERS -> riskLabelMembers(spec.labelCode?.code, tenantId, spec.limit)
        }

        logger.info("身份自然语言查询完成: tenantId={}, intent={}, total={}", tenantId, intent.code, total)
        return IdentityNaturalQueryResp(
            question = trimmed,
            interpreted = IdentityNaturalQueryResp.InterpretedQuery(
                intent = intent.code,
                keyword = spec.keyword,
                days = if (intent == IdentityQueryIntentEnum.DORMANT_MEMBERS) spec.days else null,
                labelCode = spec.labelCode?.code,
                limit = spec.limit
            ),
            total = total,
            results = results,
            disclaimer = DISCLAIMER,
            status = STATUS_GENERATED
        )
    }

    private fun roleHolders(keyword: String, limit: Int): Pair<Long, List<IdentityNaturalQueryResp.MemberBrief>> {
        val page = membershipRepository.pageMembershipsByRoleKeywordFilter(
            roleKeyword = keyword,
            extraCondition = null,
            orderBy = MembershipRepository.DEFAULT_SORT,
            pageNum = 1,
            pageSize = limit.toLong()
        )
        return page.pagination.total to page.data.map(::toBrief)
    }

    private fun permissionHolders(
        keyword: String,
        limit: Int
    ): Pair<Long, List<IdentityNaturalQueryResp.MemberBrief>> {
        val page = membershipRepository.pageMembershipsByPermissionKeywordFilter(
            permissionKeyword = keyword,
            extraCondition = null,
            orderBy = MembershipRepository.DEFAULT_SORT,
            pageNum = 1,
            pageSize = limit.toLong()
        )
        return page.pagination.total to page.data.map(::toBrief)
    }

    private fun dormantMembers(
        days: Int,
        tenantId: Long,
        tenantCode: String,
        limit: Int
    ): Pair<Long, List<IdentityNaturalQueryResp.MemberBrief>> {
        val lastLogins = auditLogService.findLastSuccessfulLogins(tenantCode)
        val cutoff = LocalDateTime.now().minusDays(days.toLong())
        val dormant = membershipRepository.listMembershipsByTenant(tenantId, status = MembershipEntity.STATUS_ACTIVE)
            .map { member -> member to lastLogins[member.username] }
            .filter { (_, lastLogin) -> lastLogin == null || lastLogin.isBefore(cutoff) }
        // 从未登录（最休眠）排最前，其余按最后登录时间升序
        val ordered = dormant.sortedWith { a, b ->
            when {
                a.second == null && b.second == null -> 0
                a.second == null -> -1
                b.second == null -> 1
                else -> requireNotNull(a.second).compareTo(requireNotNull(b.second))
            }
        }
        return ordered.size.toLong() to
            ordered.take(limit).map { (member, lastLogin) ->
                toBrief(member).copy(lastLoginAt = lastLogin?.toString())
            }
    }

    private fun riskLabelMembers(
        labelCode: String?,
        tenantId: Long,
        limit: Int
    ): Pair<Long, List<IdentityNaturalQueryResp.MemberBrief>> {
        val labelRows = riskLabelRepository.listActiveByLabelCode(tenantId, labelCode)
        if (labelRows.isEmpty()) return 0L to emptyList()
        val labelsByMember = labelRows.groupBy({ it.membershipId }, { it.labelCode })
        // 标签行已按 raised_at 降序：按首个标签的出现顺序排列成员（最近被打标在前）
        val orderedIds = labelRows.map { it.membershipId }.distinct()
        val membersById = membershipRepository.findMembershipsByIds(orderedIds)
            .filter { it.deletedAt == null }
            .associateBy { it.id }
        val briefs = orderedIds.mapNotNull { membersById[it] }
            .map { member -> toBrief(member).copy(labels = labelsByMember[member.id].orEmpty()) }
        return briefs.size.toLong() to briefs.take(limit)
    }

    private fun unmapped(question: String, spec: IdentityNaturalQueryParser.QuerySpec): IdentityNaturalQueryResp =
        IdentityNaturalQueryResp(
            question = question,
            interpreted = IdentityNaturalQueryResp.InterpretedQuery(
                intent = spec.intent?.code,
                keyword = spec.keyword,
                days = if (spec.intent == IdentityQueryIntentEnum.DORMANT_MEMBERS) spec.days else null,
                labelCode = spec.labelCode?.code,
                limit = spec.limit
            ),
            total = 0,
            results = emptyList(),
            disclaimer = DISCLAIMER,
            status = STATUS_UNMAPPED
        )

    private fun toBrief(member: MembershipEntity): IdentityNaturalQueryResp.MemberBrief =
        IdentityNaturalQueryResp.MemberBrief(
            uuid = member.uuid,
            username = member.username,
            displayName = member.displayName,
            memberType = member.memberType,
            status = member.status
        )

    private fun completeWithRetry(userPrompt: String): IdentityNaturalQueryParser.QuerySpec {
        try {
            return complete(userPrompt)
        } catch (first: Exception) {
            logger.info("身份查询参数翻译失败，重试 1 次: {}", first.message)
            try {
                return complete(userPrompt)
            } catch (second: Exception) {
                throwError(ErrorCodeEnum.AI_GENERATION_FAILED, "身份查询参数翻译失败: ${second.message}")
            }
        }
    }

    private fun complete(userPrompt: String): IdentityNaturalQueryParser.QuerySpec {
        val response = llmChatClient.complete(
            LlmChatRequest(system = IdentityNaturalQueryPromptBuilder.SYSTEM_PROMPT, user = userPrompt)
        )
        return IdentityNaturalQueryParser.parse(response.content)
    }

    companion object {
        /** 问题长度上限 */
        const val MAX_QUESTION_LENGTH = 500

        const val DISCLAIMER = "本结果由 AI 翻译查询意图与参数后执行真实数据查询，" +
            "结果以 interpreted 参数与返回行为准，仅供管理参考，不作为授权依据"

        const val STATUS_GENERATED = "GENERATED"

        const val STATUS_UNMAPPED = "UNMAPPED"
    }
}
