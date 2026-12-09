package net.uiam.core.controller.system

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.core.controller.BaseController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IpRuleEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IpRuleRepository
import net.uiam.core.search.IpRuleRsqlFilterAdapter
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.common.util.ip.IpCidrUtils
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.jooq.rsql.RsqlFilters
import java.time.OffsetDateTime

/**
 * IP 黑白名单管理 Controller（CRUD + 访问判定）
 *
 * @author UIAM Team
 */
@Tag(name = "🌐 IP 黑白名单", description = "基于 IP/CIDR 的访问控制")
@RestController
class IpRuleController(
    private val repository: IpRuleRepository
) : BaseController() {

    @Operation(summary = "分页查询 IP 规则", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
        "pageNum/pageSize/ruleType/keyword/status 为兼容旧参数，与标准参数合并而非互斥")
    @GetMapping("/sysv1/ip-rules", "/admv1/ip-rules")
    fun page(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
        @RequestParam(defaultValue = "1") pageNum: Long,
        @RequestParam(defaultValue = "20") pageSize: Long,
        @RequestParam(required = false) ruleType: String?,
        @RequestParam(required = false) keyword: String?,
        @RequestParam(required = false) status: Int?
    ): PageResult<IpRuleResp> {
        val (tenantId, spaceId) = scope()
        // legacy 单值参数并入标准 filter（合并不拒绝）
        val effectiveFilter = RsqlFilters.merge(
            filter,
            listOf(
                ruleType?.takeIf { it.isNotBlank() }?.let { "rule_type==$it" },
                status?.let { "status==$it" }
            )
        )
        val extra = listOfNotNull(
            IpRuleRsqlFilterAdapter.parse(effectiveFilter),
            IpRuleRsqlFilterAdapter.keyword(q ?: keyword)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return repository.pageIpRulesByFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = IpRuleRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page ?: pageNum),
            pageSize = PageRequests.clampSize(size ?: pageSize)
        ).map(IpRuleEntity::toResp)
    }

    @Operation(summary = "规则详情")
    @GetMapping("/sysv1/ip-rules/{id}", "/admv1/ip-rules/{id}")
    fun getById(@PathVariable id: String): IpRuleResp = repository.findByUuid(id)?.toResp()
        ?: throwError(ErrorCodeEnum.IP_RULE_NOT_FOUND)

    @Operation(summary = "创建 IP 规则")
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/sysv1/ip-rules", "/admv1/ip-rules")
    @RequiresPermission(value = ["system:ip_rule:create", "tenant:ip_rule:create"])
    fun create(@RequestBody req: SaveIpRuleReq): IpRuleResp {
        validateIpOrCidr(req.ipOrCidr)
        val (tenantId, spaceId) = scope()
        repository.findDuplicate(tenantId, spaceId, req.ruleType, req.ipOrCidr)?.let {
            throwError(ErrorCodeEnum.IP_RULE_DUPLICATED)
        }
        val entity = IpRuleEntity(
            tenantId = tenantId, spaceId = spaceId,
            name = req.name, ruleType = req.ruleType, ipOrCidr = req.ipOrCidr,
            scope = req.scope, priority = req.priority, expireAt = req.expireAt,
            description = req.description,
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity.toResp()
    }

    @Operation(summary = "更新 IP 规则")
    @PutMapping("/sysv1/ip-rules/{id}", "/admv1/ip-rules/{id}")
    @RequiresPermission(value = ["system:ip_rule:update", "tenant:ip_rule:update"])
    fun update(@PathVariable id: String, @RequestBody req: SaveIpRuleReq): IpRuleResp {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.IP_RULE_NOT_FOUND)
        validateIpOrCidr(req.ipOrCidr)
        if (entity.ipOrCidr != req.ipOrCidr || entity.ruleType != req.ruleType) {
            val (tenantId, spaceId) = scope()
            repository.findDuplicate(tenantId, spaceId, req.ruleType, req.ipOrCidr)?.let {
                throwError(ErrorCodeEnum.IP_RULE_DUPLICATED)
            }
        }
        entity.name = req.name
        entity.ruleType = req.ruleType
        entity.ipOrCidr = req.ipOrCidr
        entity.scope = req.scope
        entity.priority = req.priority
        entity.expireAt = req.expireAt
        entity.description = req.description
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity.toResp()
    }

    @Operation(summary = "删除 IP 规则")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/sysv1/ip-rules/{id}", "/admv1/ip-rules/{id}")
    @RequiresPermission(value = ["system:ip_rule:delete", "tenant:ip_rule:delete"])
    fun delete(@PathVariable id: String) {
        val entity = repository.findByUuid(id) ?: throwError(ErrorCodeEnum.IP_RULE_NOT_FOUND)
        repository.softDelete(entity.id!!, RequestContext.getUserId()?.toString())
    }

    @Operation(summary = "判定 IP 是否允许访问")
    @GetMapping("/sysv1/ip-rules/check", "/admv1/ip-rules/check")
    fun check(@RequestParam ip: String, @RequestParam(required = false) scope: String?): IpCheckResult {
        val (tenantId, spaceId) = scopePair()
        val rules = repository.listActiveRules(tenantId, spaceId, scope)
        val now = OffsetDateTime.now()
        // 规则已按 priority 升序。优先级高的先匹配。
        // 白名单命中 → 直接放行；黑名单命中 → 拒绝；都没命中 → 默认放行。
        var matchedWhitelist: IpRuleEntity? = null
        var matchedBlacklist: IpRuleEntity? = null
        for (rule in rules) {
            // 过滤已过期
            if (rule.expireAt != null && rule.expireAt!!.isBefore(now)) continue
            if (matchesIp(rule.ipOrCidr, ip)) {
                if (rule.ruleType == "whitelist") {
                    matchedWhitelist = rule
                    break // 白名单优先，命中即放行
                } else {
                    matchedBlacklist = rule
                }
            }
        }
        return when {
            matchedWhitelist != null -> IpCheckResult(allowed = true, matchedRule = matchedWhitelist.toResp(), reason = "whitelist")
            matchedBlacklist != null -> IpCheckResult(allowed = false, matchedRule = matchedBlacklist.toResp(), reason = "blacklist")
            else -> IpCheckResult(allowed = true, matchedRule = null, reason = "default_allow")
        }
    }

    // ============================ Helpers ============================

    private fun validateIpOrCidr(ipOrCidr: String) {
        throwError(!IpCidrUtils.isValid(ipOrCidr),
            ErrorCodeEnum.VALIDATION_ERROR, "IP/CIDR 格式非法: $ipOrCidr")
    }

    /** 判断目标 IP 是否落在 IP/CIDR 规则范围内 */
    private fun matchesIp(ipOrCidr: String?, targetIp: String): Boolean =
        IpCidrUtils.matches(ipOrCidr, targetIp)

    private fun scope(): Pair<Long, Long> =
        if (RequestContext.isSystemTenant()) 0L to 0L
        else (RequestContext.getTenantId() ?: 0L) to (RequestContext.getSpaceId() ?: 0L)

    /** check 接口：系统级查全部；非系统级查系统+当前租户 */
    private fun scopePair(): Pair<Long, Long> = scope()
}

data class SaveIpRuleReq(
    val name: String? = null,
    val ruleType: String = "blacklist",
    val ipOrCidr: String,
    val scope: String = "all",
    val priority: Int = 100,
    val expireAt: OffsetDateTime? = null,
    val description: String? = null
)

data class IpCheckResult(
    val allowed: Boolean,
    val matchedRule: IpRuleResp?,
    val reason: String
)

data class IpRuleResp(
    /** 规则 uuid（对外唯一标识） */
    val id: String,
    val name: String?,
    val ruleType: String,
    val ipOrCidr: String?,
    val scope: String,
    val priority: Int,
    val expireAt: OffsetDateTime?,
    val description: String?,
    val status: Int,
    val updatedAt: OffsetDateTime?
)

fun IpRuleEntity.toResp(): IpRuleResp = IpRuleResp(
    id = uuid!!,
    name = name, ruleType = ruleType, ipOrCidr = ipOrCidr, scope = scope,
    priority = priority, expireAt = expireAt, description = description, status = status, updatedAt = updatedAt
)
