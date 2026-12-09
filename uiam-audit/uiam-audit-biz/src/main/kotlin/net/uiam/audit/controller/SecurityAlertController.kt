package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.audit.domain.entity.SecurityAlertEntity
import net.uiam.audit.domain.resp.AlertInvestigationResp
import net.uiam.audit.service.impl.AlertInvestigationService
import net.uiam.audit.service.impl.SecurityAlertServiceImpl
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.repository.IdentityRepository
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * 安全告警 Controller（查询 + 处置 + 统计）
 *
 * @author UIAM Team
 */
@Tag(name = "🚨 安全告警", description = "安全事件告警与处置")
@RestController
class SecurityAlertController(
    private val service: SecurityAlertServiceImpl,
    private val identityRepository: IdentityRepository,
    private val alertInvestigationService: AlertInvestigationService,
) {

    @Operation(
        summary = "分页查询安全告警",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "pageNum/pageSize/alertType/severity/status/identityId(uuid) 为兼容旧参数，与标准参数合并而非互斥"
    )
    @GetMapping("/sysv1/security-alerts", "/admv1/security-alerts")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) alertType: String?,
        @RequestParam(required = false) severity: String?,
        @RequestParam(required = false) status: String?,
        @RequestParam(required = false) identityId: String?
    ): PageResult<SecurityAlertResp> {
        // legacy 单值参数并入标准 filter（合并不拒绝）；
        // identityId 为 uuid，解析为内部 id 后并入（未解析到 → 空结果哨兵值）
        val identityIdFragment = identityId?.let { uuid ->
            "identity_id==${identityRepository.findIdentityByUuid(uuid)?.id ?: -1L}"
        }
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                alertType?.takeIf { it.isNotBlank() }?.let { "alert_type==$it" },
                severity?.takeIf { it.isNotBlank() }?.let { "severity==$it" },
                status?.takeIf { it.isNotBlank() }?.let { "status==$it" },
                identityIdFragment
            )
        )
        val result = service.pageByFilter(
            filter = effectiveFilter,
            q = q,
            sort = sort,
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        )
        val identityById = identityRepository
            .findIdentitiesByIds(result.data.mapNotNull { it.identityId }.distinct())
            .associateBy { it.id!! }
        return result.map { it.toResp(identityById) }
    }

    @Operation(summary = "告警详情")
    @GetMapping("/sysv1/security-alerts/{id}", "/admv1/security-alerts/{id}")
    fun getById(@PathVariable id: String): SecurityAlertResp =
        service.getByUuid(id).toRespWithSingleIdentity()

    @Operation(summary = "处置告警")
    @PostMapping("/sysv1/security-alerts/{id}/handle", "/admv1/security-alerts/{id}/handle")
    @RequiresPermission(value = ["system:security_alert:handle", "tenant:security_alert:handle"])
    fun handle(
        @PathVariable id: String,
        @RequestParam status: String,
        @RequestParam(required = false) handleNote: String?
    ): SecurityAlertResp {
        val internalId = service.getByUuid(id).id!!
        return service.handle(internalId, status, handleNote).toRespWithSingleIdentity()
    }

    @Operation(summary = "告警状态统计（看板）")
    @GetMapping("/sysv1/security-alerts/stats", "/admv1/security-alerts/stats")
    fun stats(): Map<String, Int> = service.stats()

    @Operation(
        summary = "AI 调查摘要",
        description = "LLM 依据告警记录与该标识最近登录尝试流水生成调查摘要与处置建议（只读不落库）；" +
            "处置仍走 handle 端点。仅挂 admv1 面：LLM 生成是管理端人工调查语义"
    )
    @PostMapping("/admv1/security-alerts/{id}/investigate")
    @RequiresPermission(value = ["tenant:security_alert:handle"])
    fun investigate(@PathVariable id: String): AlertInvestigationResp = alertInvestigationService.investigate(id)

    private fun SecurityAlertEntity.toRespWithSingleIdentity(): SecurityAlertResp {
        val identityById = identityId?.let { identityRepository.findIdentityById(it) }
            ?.let { mapOf(it.id!! to it) }
            ?: emptyMap()
        return toResp(identityById)
    }
}

data class SecurityAlertResp(
    /** 告警 uuid（对外唯一标识） */
    val id: String,
    val alertType: String?,
    val severity: String,
    /** 关联身份（uuid + 行上用户名快照；identity_id 为空的告警为 null） */
    val identity: IdentityRef?,
    val username: String?,
    val clientIp: String?,
    val location: String?,
    val userAgent: String?,
    val deviceId: String?,
    val detail: String?,
    val status: String,
    val handledBy: String?,
    val handledAt: OffsetDateTime?,
    val handleNote: String?,
    val occurredAt: OffsetDateTime?,
    val createdAt: OffsetDateTime?
)

fun SecurityAlertEntity.toResp(identityById: Map<Long, net.uiam.core.domain.entity.IdentityEntity>): SecurityAlertResp =
    SecurityAlertResp(
        id = uuid!!,
        alertType = alertType,
        severity = severity,
        identity = identityId?.let { identityById[it]?.uuid }
            ?.let { uuid -> IdentityRef(uuid = uuid, username = username) },
        username = username,
        clientIp = clientIp,
        location = location,
        userAgent = userAgent,
        deviceId = deviceId,
        detail = detail,
        status = status,
        handledBy = handledBy,
        handledAt = handledAt,
        handleNote = handleNote,
        occurredAt = occurredAt,
        createdAt = createdAt
    )
