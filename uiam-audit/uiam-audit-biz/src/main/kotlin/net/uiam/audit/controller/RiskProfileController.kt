package net.uiam.audit.controller

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.entity.RiskProfileEntity
import net.uiam.audit.domain.resp.RiskExplanationResp
import net.uiam.audit.domain.resp.RiskLabelResp
import net.uiam.audit.domain.resp.RiskProfileResp
import net.uiam.audit.service.impl.RiskExplanationService
import net.uiam.audit.service.impl.RiskProfileService
import net.uiam.audit.service.impl.ToxicPermissionCombinationService
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tools.jackson.databind.json.JsonMapper

/**
 * 成员风险画像 Controller（employee-risk-profiling P16）。
 *
 * 管理端只读 + 两个显式动作（解释 / 重算）；风险分与标签由引擎自动维护，
 * 不提供手工改分端点——人工处置走既有安全告警 handle 流程。
 *
 * @author UIAM Team
 * @since 2026-09-11
 */
@Tag(name = "👥 成员风险画像", description = "登录信号/权限组合/离职窗口聚合的员工风险画像与解释")
@RestController
class RiskProfileController(
    private val riskProfileService: RiskProfileService,
    private val toxicPermissionCombinationService: ToxicPermissionCombinationService,
    private val riskExplanationService: RiskExplanationService,
    private val membershipRepository: MembershipRepository
) {

    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    @Operation(
        summary = "分页查询成员风险画像",
        description = "标准参数：q(用户名关键词)/filter(RSQL: risk_level/current_score/username/computed_at 等)/sort/page/size；" +
            "默认按 current_score 降序（最高风险在前）"
    )
    @GetMapping("/admv1/risk-profiles")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?
    ): PageResult<RiskProfileResp> {
        val result = riskProfileService.pageByFilter(
            filter = filter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: 1),
            pageSize = PageRequests.clampSize(size ?: 20)
        )
        val tenantId = RequestContext.getTenantId() ?: 0L
        val membershipById = membershipRepository
            .findMembershipsByIds(result.data.mapNotNull { it.membershipId }.distinct())
            .associateBy { it.id!! }
        val labelsByMember = riskProfileService.listActiveLabelsByMembershipIds(
            tenantId, result.data.mapNotNull { it.membershipId }.distinct()
        )
        return result.map { it.toResp(membershipById, labelsByMember[it.membershipId].orEmpty()) }
    }

    @Operation(summary = "画像详情（含生效信号与标签）")
    @GetMapping("/admv1/risk-profiles/{uuid}")
    fun detail(@PathVariable uuid: String): RiskProfileResp = toDetailResp(riskProfileService.getByUuid(uuid))

    @Operation(summary = "成员当前生效风险标签")
    @GetMapping("/admv1/risk-profiles/{uuid}/labels")
    fun labels(@PathVariable uuid: String): PageResult<RiskLabelResp> {
        val profile = riskProfileService.getByUuid(uuid)
        val membership = membershipRepository.findMembershipById(profile.membershipId)
        return (riskProfileService.listActiveLabels(profile.tenantId, profile.membershipId)).toPageAll()
            .map { it.toResp(membership) }
    }

    @Operation(
        summary = "AI 风险解释",
        description = "把画像信号/标签/近期告警装配为可读解释与处置建议（只读不落库）；" +
            "分数由规则引擎产出，LLM 未配置时返回模板解释（source 字段区分）"
    )
    @PostMapping("/admv1/risk-profiles/{uuid}/explanation")
    @RequiresPermission(value = ["tenant:risk_profile:view"])
    fun explain(@PathVariable uuid: String): RiskExplanationResp = riskExplanationService.explain(uuid)

    @Operation(
        summary = "重算画像",
        description = "显式触发权限组合/高权限/离职窗口全量重算（角色类权限变更等事件外场景的补偿入口）"
    )
    @PostMapping("/admv1/risk-profiles/{uuid}/recalculate")
    @RequiresPermission(value = ["tenant:risk_profile:manage"])
    fun recalculate(@PathVariable uuid: String): RiskProfileResp {
        val profile = riskProfileService.getByUuid(uuid)
        toxicPermissionCombinationService.evaluateMembership(
            tenantId = profile.tenantId,
            membershipId = profile.membershipId,
            username = profile.username
        )
        riskProfileService.refreshDepartureWeight(profile.tenantId, profile.membershipId)
        return toDetailResp(riskProfileService.getByUuid(uuid))
    }

    // ============================ 映射 ============================

    private fun toDetailResp(profile: RiskProfileEntity): RiskProfileResp {
        val membership = membershipRepository.findMembershipById(profile.membershipId)
        val labels = riskProfileService.listActiveLabels(profile.tenantId, profile.membershipId)
        return profile.toResp(mapOf(profile.membershipId to membership), labels)
    }

    private fun RiskProfileEntity.toResp(
        membershipById: Map<Long, MembershipEntity?>,
        labels: List<net.uiam.audit.domain.entity.RiskLabelEntity>
    ): RiskProfileResp {
        val view = riskProfileService.effectiveView(this)
        val membership = membershipById[membershipId]
        return RiskProfileResp(
            id = uuid ?: "",
            memberId = membership?.uuid ?: "",
            username = username ?: membership?.username,
            displayName = membership?.displayName,
            currentScore = view.score,
            riskLevel = view.level,
            signals = view.signals.map {
                RiskProfileResp.SignalFactor(
                    code = it.code,
                    weight = it.weight,
                    detail = it.detail,
                    raisedAt = it.raisedAt
                )
            },
            labels = labels.map { it.toResp(membership) },
            lastEventAt = lastEventAt,
            computedAt = computedAt,
            createdAt = createdAt,
            updatedAt = updatedAt
        )
    }

    private fun net.uiam.audit.domain.entity.RiskLabelEntity.toResp(
        membership: MembershipEntity?
    ): RiskLabelResp = RiskLabelResp(
        id = uuid ?: "",
        memberId = membership?.uuid ?: "",
        username = username ?: membership?.username,
        labelCode = labelCode,
        labelDescription = net.uiam.audit.domain.enums.MemberRiskLabelEnum.fromCode(labelCode)?.description,
        source = source,
        reason = reason,
        evidence = evidence?.let {
            try {
                jsonMapper.readTree(it)
            } catch (e: Exception) {
                null
            }
        },
        active = active,
        raisedAt = raisedAt,
        clearedAt = clearedAt,
        expiresAt = expiresAt,
        createdAt = createdAt
    )
}
