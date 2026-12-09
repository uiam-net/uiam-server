package net.uiam.agent.service.impl

import org.jooq.Condition
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.enums.AgentAutonomyLevel
import net.uiam.agent.domain.req.template.AgentTemplateCreateReq
import net.uiam.agent.domain.req.template.AgentTemplateUpdateReq
import net.uiam.agent.domain.resp.AgentTemplateResp
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.agent.search.AgentTemplateRsqlFilterAdapter
import net.uiam.agent.service.IAgentTemplateService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import java.time.OffsetDateTime

/**
 * AI 服务定义（AgentTemplate）服务实现
 *
 * - 版本化：同租户 code+version 撞 → `AGENT_CODE_DUPLICATED`（30039，
 *   对齐 DB 约束 uk_agent_templates_tenant_code_version）；修订走"新版本行"，
 *   本服务 update 刻意不改 code/version；
 * - 系统内置模板（tenant_id=0）全租户可读（读查找带哨兵基线），但仅平台可写：
 *   update/delete 在租户归属校验不过时抛 `OPERATION_NOT_ALLOWED`（40004）；
 * - JSON 列（role_ids/scopes/boundary）为原始 JSON 文本，解析/序列化都在
 *   service 层做（与 authn_applications.allowed_scopes 的存储惯例一致）；
 * - 删除保护：被 agent 实例引用 → `AGENT_TEMPLATE_IN_USE`（30032）；
 * - Resp 遵循裁决 R6：role_ids 不对外，只出 roles_count，内部 Long 数组
 *   走 `@JsonIgnore internalRoleIds` 双轨字段。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Service
open class AgentTemplateServiceImpl(
    private val agentTemplateRepository: AgentTemplateRepository,
    private val tenantRepository: TenantRepository
) : IAgentTemplateService {

    private val logger = LoggerFactory.getLogger(AgentTemplateServiceImpl::class.java)

    // ========== 创建 ==========

    @Transactional
    override fun create(request: AgentTemplateCreateReq): AgentTemplateResp {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        val code = request.code.trim()
        val version = request.version.trim()

        // (tenant_id, code, version) 唯一（DB 约束兜底，此处先做业务层预检）
        agentTemplateRepository.findByCode(tenantId, code, version)?.let {
            throwError(ErrorCodeEnum.AGENT_CODE_DUPLICATED, "模板编码已存在: $code@$version")
        }

        val defaultAutonomy = request.defaultAutonomyLevel?.let { raw ->
            AgentAutonomyLevel.fromCodeOrNull(raw)?.code
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: $raw")
        } ?: AgentAutonomyLevel.DEFAULT.code
        val now = OffsetDateTime.now()
        val currentUserId = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        val entity = AgentTemplateEntity(
            id = agentTemplateRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            code = code,
            name = request.name,
            displayName = request.displayName,
            description = request.description,
            version = version,
            roleIds = toJson(request.roleIds),
            scopes = toJson(request.scopes),
            boundary = toJson(request.boundary),
            allowDelegation = request.allowDelegation,
            maxTokenTtlSeconds = request.maxTokenTtlSeconds,
            maxSessionTtlSeconds = request.maxSessionTtlSeconds,
            maxDelegationDepth = request.maxDelegationDepth,
            riskLevel = request.riskLevel ?: AgentTemplateEntity.RISK_MEDIUM,
            defaultAutonomyLevel = defaultAutonomy,
            status = request.status ?: 1,
            createdBy = currentUserId,
            updatedBy = currentUserId,
            createdAt = now,
            updatedAt = now
        )
        agentTemplateRepository.insert(entity)
        logger.info(
            "创建 Agent 模板: tenantId={}, code={}, version={}, uuid={}",
            tenantId, code, version, entity.uuid
        )
        return toResp(entity)
    }

    // ========== 查询 ==========

    override fun getByUuid(uuid: String): AgentTemplateResp? {
        return agentTemplateRepository.findByUuid(uuid)?.let(::toResp)
    }

    override fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentTemplateResp> {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
        val extra = listOfNotNull(
            AgentTemplateRsqlFilterAdapter.parse(filter),
            AgentTemplateRsqlFilterAdapter.keyword(q)
        ).reduceOrNull(Condition::and)
        val page = agentTemplateRepository.pageByFilter(
            tenantId = tenantId,
            extra = extra,
            orderBy = AgentTemplateRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
        // tenant uuid 解析按去重后的内部 id 缓存（页内通常只有当前租户 + 0 号系统租户；
        // 查过的 id 即便无租户行——tenant_id=0——也不再回源查询）
        val tenantUuids = page.data.mapNotNull { it.tenantId }.distinct()
            .associateWith { tenantRepository.findTenantById(it)?.uuid }
        val resps = page.data.map { toResp(it) { tenantId -> tenantUuids[tenantId] } }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    // ========== 更新 ==========

    @Transactional
    override fun update(uuid: String, request: AgentTemplateUpdateReq): AgentTemplateResp? {
        val entity = agentTemplateRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "Agent 模板不存在: $uuid")
        // 读查找含系统内置模板（tenant_id=0 全租户可读），但写仅限模板所属租户本人
        requireTenantOwned(entity)

        logger.info("更新 Agent 模板: uuid={}, code={}, version={}", uuid, entity.code, entity.version)

        // 仅治理元数据可变；code/version/role_ids/allow_delegation/TTL/深度
        // 不在此端点变更——改版本走"新版本行"语义（Req 亦不含这些字段）
        request.displayName?.let { entity.displayName = it }
        request.description?.let { entity.description = it }
        request.scopes?.let { entity.scopes = toJson(it) }
        request.boundary?.let { entity.boundary = toJson(it) }
        request.riskLevel?.let { entity.riskLevel = it }
        request.defaultAutonomyLevel?.let { raw ->
            entity.defaultAutonomyLevel = AgentAutonomyLevel.fromCodeOrNull(raw)?.code
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法自主度分级: $raw")
        }
        request.status?.let { entity.status = it }
        entity.updatedBy = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        entity.updatedAt = OffsetDateTime.now()

        agentTemplateRepository.update(entity)
        return toResp(entity)
    }

    // ========== 删除 ==========

    @Transactional
    override fun delete(uuid: String): Boolean {
        val entity = agentTemplateRepository.findByUuid(uuid) ?: return false
        // 系统内置模板全租户可读，但仅平台可删（同 update 的租户归属校验）
        requireTenantOwned(entity)
        val templateId = entity.id ?: return false
        // spec 9.1 DELETE 语义：被 agent 实例引用的模板不可删除
        val references = agentTemplateRepository.countActiveReferences(templateId)
        throwError(
            should = references > 0,
            errorCode = ErrorCodeEnum.AGENT_TEMPLATE_IN_USE,
            "模板仍被 ${references} 个 Agent 引用，禁止删除: ${entity.code}@${entity.version}"
        )
        logger.info("软删除 Agent 模板: uuid={}, code={}, version={}", uuid, entity.code, entity.version)
        agentTemplateRepository.softDelete(templateId, SecurityUtils.getCurrentUserId()?.toLongOrNull())
        return true
    }

    // ========== 私有工具 ==========

    /**
     * 写路径租户归属校验（update/delete 共用）。
     *
     * 语义裁定：系统内置模板（tenant_id=0）对全租户只读——可查询、可实例化，
     * 仅平台可写；租户侧变更统一抛 `OPERATION_NOT_ALLOWED`（40004，message
     * 「租户不可修改系统内置模板」），而非 404（读得到却改不了，404 语义误导）。
     * 仓储层 UPDATE/softDelete 仍带严格租户谓词（andTenantIdIfScoped）作为
     * 第二道防线（防静默 0 行更新），两层缺一不可。
     */
    private fun requireTenantOwned(entity: AgentTemplateEntity) {
        throwError(
            should = entity.tenantId != RequestContext.getTenantId(),
            errorCode = ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "租户不可修改系统内置模板: ${entity.code}@${entity.version}"
        )
    }

    private fun toResp(entity: AgentTemplateEntity): AgentTemplateResp =
        toResp(entity, ::resolveTenantUuid)

    /** [resolveTenantUuid] 为租户内部 id → uuid 解析函数（页路径传缓存版避免逐行回源） */
    private fun toResp(
        entity: AgentTemplateEntity,
        resolveTenantUuid: (Long) -> String?
    ): AgentTemplateResp {
        val roleIds = parseLongList(entity.roleIds)
        return AgentTemplateResp(
            id = entity.uuid,
            internalId = entity.id,
            code = entity.code,
            name = entity.name,
            version = entity.version,
            displayName = entity.displayName,
            description = entity.description,
            scopes = parseStringList(entity.scopes),
            boundary = parseBoundaryMap(entity.boundary),
            allowDelegation = entity.allowDelegation,
            maxTokenTtlSeconds = entity.maxTokenTtlSeconds,
            maxSessionTtlSeconds = entity.maxSessionTtlSeconds,
            maxDelegationDepth = entity.maxDelegationDepth,
            riskLevel = entity.riskLevel,
            defaultAutonomyLevel = entity.defaultAutonomyLevel,
            status = entity.status,
            rolesCount = roleIds?.size ?: 0,
            internalRoleIds = roleIds,
            createdAt = entity.createdAt,
            tenantId = entity.tenantId?.let(resolveTenantUuid),
            internalTenantId = entity.tenantId
        )
    }

    private fun resolveTenantUuid(tenantId: Long): String? =
        tenantRepository.findTenantById(tenantId)?.uuid

    private fun toJson(value: Any?): String? {
        if (value == null) {
            return null
        }
        return runCatching { JacksonUtils.convertJsonStr(value) }
            .onFailure { logger.warn("Agent 模板 JSON 序列化失败", it) }
            .getOrNull()
    }

    private fun parseLongList(json: String?): List<Long>? {
        val text = json?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { JacksonUtils.parseList(text, Long::class.java) }
            .onFailure { logger.warn("Agent 模板 role_ids JSON 解析失败: {}", text, it) }
            .getOrNull()
    }

    private fun parseStringList(json: String?): List<String>? {
        val text = json?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { JacksonUtils.parseList(text, String::class.java) }
            .onFailure { logger.warn("Agent 模板 scopes JSON 解析失败: {}", text, it) }
            .getOrNull()
    }

    private fun parseBoundaryMap(json: String?): Map<String, Any>? {
        val text = json?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { JacksonUtils.parseMap(text) }
            .onFailure { logger.warn("Agent 模板 boundary JSON 解析失败: {}", text, it) }
            .getOrNull()
    }
}
