package net.uiam.agent.service.impl

import org.jooq.Condition
import org.slf4j.LoggerFactory
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.agent.domain.req.CreateAgentToolReq
import net.uiam.agent.domain.req.UpdateAgentToolReq
import net.uiam.agent.domain.resp.AgentToolResp
import net.uiam.agent.repository.AgentToolRepository
import net.uiam.agent.search.AgentToolRsqlFilterAdapter
import net.uiam.agent.service.IAgentToolService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.OffsetDateTime

/**
 * MCP 工具服务实现
 *
 * CRUD + 「当前主体可见工具」过滤（基于 SecurityContext authorities 中的 PERM_* 前缀）。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Service
open class AgentToolServiceImpl(
    private val agentToolRepository: AgentToolRepository,
    private val spaceRepository: net.uiam.core.repository.SpaceRepository
) : IAgentToolService {

    /** 空间 uuid → 内部 id（入参 uuid 化约定）。 */
    private fun resolveSpaceInternalId(uuid: String): Long =
        spaceRepository.findSpaceByUuid(uuid)?.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间不存在: $uuid")

    private val logger = LoggerFactory.getLogger(AgentToolServiceImpl::class.java)

    companion object {
        private const val PERM_PREFIX = "PERM_"
    }

    // ========== CRUD ==========

    @Transactional
    override fun create(request: CreateAgentToolReq): AgentToolResp {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        logger.info(
            "创建 MCP 工具: tenantId={}, name={}, handlerType={}, requiredPermission={}",
            tenantId, request.name, request.handlerType, request.requiredPermission
        )

        if ("HTTP_WEBHOOK".equals(request.handlerType, ignoreCase = true)) {
            throwError(
                ErrorCodeEnum.OPERATION_NOT_ALLOWED,
                "HTTP_WEBHOOK 工具执行器已按 ADR-7 退役，外部工具请注册为出站授权策略（/admv1/agent-outbound/tool-authorizations）"
            )
        }

        // 唯一性校验：同租户下工具名不可重复
        agentToolRepository.findByTenantAndName(tenantId, request.name)?.let {
            throwError(ErrorCodeEnum.BUSINESS_ERROR, "工具名已存在: ${request.name}")
        }

        val now = OffsetDateTime.now()
        val currentUserId = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        val entity = AgentToolEntity(
            id = agentToolRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = request.spaceId?.let(::resolveSpaceInternalId) ?: RequestContext.getSpaceId(),
            name = request.name,
            displayName = request.displayName,
            description = request.description,
            inputSchema = request.inputSchema,
            handlerType = request.handlerType,
            handlerConfig = request.handlerConfig,
            requiredPermission = request.requiredPermission,
            status = 1,
            createdBy = currentUserId,
            updatedBy = currentUserId,
            createdAt = now,
            updatedAt = now
        )
        agentToolRepository.insert(entity)
        logger.info("MCP 工具创建成功: id={}, uuid={}, name={}", entity.id, entity.uuid, entity.name)
        return toResp(entity)
    }

    override fun getById(id: Long): AgentToolResp? {
        return agentToolRepository.findById(id)?.let(::toResp)
    }

    override fun getByUuid(uuid: String): AgentToolResp? {
        return agentToolRepository.findByUuid(uuid)?.let(::toResp)
    }

    override fun getByTenantAndName(tenantId: Long, name: String): AgentToolResp? {
        return agentToolRepository.findByTenantAndName(tenantId, name)?.let(::toResp)
    }

    override fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentToolResp> {
        val extra = listOfNotNull(
            AgentToolRsqlFilterAdapter.parse(filter),
            AgentToolRsqlFilterAdapter.keyword(q)
        ).reduceOrNull(Condition::and)
        return agentToolRepository.pageByFilter(
            tenantId = RequestContext.getTenantId(),
            extraCondition = extra,
            orderBy = AgentToolRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).map(::toResp)
    }

    @Transactional
    override fun update(uuid: String, request: UpdateAgentToolReq): AgentToolResp? {
        val entity = agentToolRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "工具不存在: $uuid")

        logger.info(
            "更新 MCP 工具: uuid={}, name={} -> {}, requiredPermission={}",
            uuid, entity.name, request.name, request.requiredPermission
        )

        // 改名时校验唯一性
        val newName = request.name
        if (!newName.isNullOrBlank() && newName != entity.name) {
            val tenantId = entity.tenantId
                ?: RequestContext.getTenantId()
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取租户ID")
            agentToolRepository.findByTenantAndName(tenantId, newName)?.let {
                if (it.id != entity.id) {
                    throwError(ErrorCodeEnum.BUSINESS_ERROR, "工具名已存在: $newName")
                }
            }
            entity.name = newName
        }

        request.displayName?.let { entity.displayName = it }
        request.description?.let { entity.description = it }
        request.inputSchema?.let { entity.inputSchema = it }
        request.handlerType?.let { entity.handlerType = it }
        request.handlerConfig?.let { entity.handlerConfig = it }
        request.requiredPermission?.let { entity.requiredPermission = it }
        request.status?.let { entity.status = it }
        request.spaceId?.let { entity.spaceId = resolveSpaceInternalId(it) }
        entity.updatedBy = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        entity.updatedAt = OffsetDateTime.now()

        agentToolRepository.update(entity)
        return toResp(entity)
    }

    @Transactional
    override fun delete(uuid: String): Boolean {
        val entity = agentToolRepository.findByUuid(uuid) ?: return false
        logger.info("软删除 MCP 工具: uuid={}, name={}", uuid, entity.name)
        agentToolRepository.softDelete(
            entity.id ?: return false,
            SecurityUtils.getCurrentUserId()?.toLongOrNull()
        )
        return true
    }

    // ========== MCP tools/list ==========

    override fun listToolsForCurrentSubject(): List<AgentToolResp> {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        // 当前主体持有的权限 authorities（PERM_ 前缀）
        val authorities = SecurityContextHolder.getContext().authentication?.authorities
            ?.map { it.authority }
            ?: emptyList()

        val tools = agentToolRepository.listActiveByTenant(tenantId)
        return tools
            .filter { tool ->
                // 无 required_permission 的工具对所有登录主体开放
                val required = tool.requiredPermission
                required.isNullOrBlank() || authorities.contains("$PERM_PREFIX$required")
            }
            .map(::toResp)
    }

    // ========== mapping ==========

    private fun toResp(entity: AgentToolEntity): AgentToolResp {
        return AgentToolResp(
            id = entity.uuid,
            internalId = entity.id,
            name = entity.name,
            displayName = entity.displayName,
            description = entity.description,
            inputSchema = entity.inputSchema,
            handlerType = entity.handlerType,
            requiredPermission = entity.requiredPermission,
            status = entity.status
        )
    }
}
