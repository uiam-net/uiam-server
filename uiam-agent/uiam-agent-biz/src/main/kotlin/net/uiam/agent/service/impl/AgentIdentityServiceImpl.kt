package net.uiam.agent.service.impl

import org.jooq.Condition
import org.jooq.exception.DataAccessException
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.dao.DataIntegrityViolationException
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.event.AgentLifecycleEvent
import net.uiam.agent.domain.req.RegisterAgentIdentityReq
import net.uiam.agent.domain.req.UpdateAgentIdentityReq
import net.uiam.agent.domain.resp.AgentIdentityResp
import net.uiam.agent.identity.aic.AicCodec
import net.uiam.agent.identity.aic.AicStructureResult
import net.uiam.agent.identity.aic.AicType
import net.uiam.agent.identity.aic.ParsedAic
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.search.AgentIdentityRsqlFilterAdapter
import net.uiam.agent.service.IAgentIdentityService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.util.SecurityUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import java.time.OffsetDateTime

/**
 * 智能体身份码（AIC）登记服务实现（M1 手工登记模式）。
 *
 * - 登记前做 AIC 结构校验（[AicCodec]，GB/Z 185.2 十级 OID）；
 * - 同租户软删行复活，保证 `aic` 全局唯一约束下可重新登记；
 * - 跨租户撞码由唯一约束在 insert 时暴露，映射为业务错误；
 * - 生命周期（锁定/解锁/注销）对齐 GB/Z 185.3 账户语义。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
@Service
open class AgentIdentityServiceImpl(
    private val agentIdentityRepository: AgentIdentityRepository,
    // AIC → lifecycle 同步链路（AgentServiceImpl 实现）；可空保旧单测构造编译，
    // Spring 上下文中由 AgentServiceImpl 注入（C.2.1 撤销矩阵 AIC→lifecycle 方向）
    private val agentLifecycleLink: AgentLifecycleLink? = null,
    // AIC 生命周期 webhook 事件发布（Task 9：AFTER_COMMIT 监听器消费）；可空保旧单测构造编译，
    // Spring 上下文中由容器注入 ApplicationEventPublisher
    private val eventPublisher: ApplicationEventPublisher? = null
) : IAgentIdentityService {

    private val logger = LoggerFactory.getLogger(AgentIdentityServiceImpl::class.java)

    // ========== 登记 ==========

    @Transactional
    override fun register(request: RegisterAgentIdentityReq): AgentIdentityResp {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")

        val parsed = parseOrThrow(request.aic)
        val aic = AicCodec.normalize(request.aic)

        // 实体 AIC 的本体归属校验：本体须为 ONTOLOGY 且与本体的 L1~L8 码段一致
        val ontologyAic = request.ontologyAic?.let { raw ->
            val ontology = parseOrThrow(raw, "本体 AIC")
            throwError(
                should = ontology.type != AicType.ONTOLOGY,
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "本体 AIC 的实体序列号（L9）必须为 0: $raw"
            )
            throwError(
                should = !sameOntologyLineage(parsed, ontology),
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "本体 AIC 与实体 AIC 的 L1~L8 码段不一致: $raw vs $aic"
            )
            AicCodec.normalize(raw)
        }

        // ONTOLOGY 登记不携带本体指向
        throwError(
            should = parsed.type == AicType.ONTOLOGY && ontologyAic != null,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "本体 AIC 登记不需要再指定本体: $aic"
        )

        val applicationId = agentIdentityRepository.applicationIdByUuid(request.applicationId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "应用不存在: ${request.applicationId}")

        val now = OffsetDateTime.now()
        val currentUserId = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        val issuer = request.aicIssuer?.let(AicCodec::normalize) ?: parsed.arspCode

        // 同租户已有同 AIC 行：未删除 → 拒绝；软删除 → 复活（更新原行，保持全局唯一约束）
        val existing = agentIdentityRepository.findByAicAnyState(tenantId, aic)
        if (existing != null) {
            if (existing.deletedAt == null) {
                throwError(ErrorCodeEnum.BUSINESS_ERROR, "智能体身份码已登记: $aic")
            }
            existing.applicationId = applicationId
            existing.aicType = parsed.type.name
            existing.aicStatus = AgentIdentityEntity.STATUS_REGISTERED
            existing.ontologyAic = ontologyAic
            existing.aicIssuer = issuer
            existing.aicRegisteredAt = now
            existing.aicRevokedAt = null
            existing.caiSerial = request.caiSerial
            existing.caiNotAfter = request.caiNotAfter
            existing.updatedBy = currentUserId
            existing.updatedAt = now
            existing.deletedAt = null
            agentIdentityRepository.update(existing)
            logger.info(
                "复活 AIC 登记: tenantId={}, aic={}, applicationId={}",
                tenantId, aic, applicationId
            )
            return toResp(existing, request.applicationId)
        }

        val entity = AgentIdentityEntity(
            id = agentIdentityRepository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            applicationId = applicationId,
            aic = aic,
            aicType = parsed.type.name,
            aicStatus = AgentIdentityEntity.STATUS_REGISTERED,
            ontologyAic = ontologyAic,
            aicIssuer = issuer,
            aicRegisteredAt = now,
            caiSerial = request.caiSerial,
            caiNotAfter = request.caiNotAfter,
            source = AgentIdentityEntity.SOURCE_MANUAL,
            createdBy = currentUserId,
            updatedBy = currentUserId,
            createdAt = now,
            updatedAt = now
        )
        try {
            agentIdentityRepository.insert(entity)
        } catch (e: DataIntegrityViolationException) {
            throwDuplicateAic(aic, e)
        } catch (e: DataAccessException) {
            throwDuplicateAic(aic, e)
        }
        logger.info(
            "登记 AIC: tenantId={}, aic={}, type={}, applicationId={}",
            tenantId, aic, entity.aicType, applicationId
        )
        return toResp(entity, request.applicationId)
    }

    // ========== 查询 ==========

    override fun getByUuid(uuid: String): AgentIdentityResp? {
        return agentIdentityRepository.findByUuid(uuid)?.let(::toRespWithApplication)
    }

    override fun getByAic(aic: String): AgentIdentityResp? {
        val tenantId = RequestContext.getTenantId() ?: return null
        return agentIdentityRepository.findByAic(tenantId, AicCodec.normalize(aic))?.let(::toRespWithApplication)
    }

    override fun pageByFilter(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentIdentityResp> {
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无法获取当前租户ID")
        val extra = listOfNotNull(
            AgentIdentityRsqlFilterAdapter.parse(filter),
            AgentIdentityRsqlFilterAdapter.keyword(q)
        ).reduceOrNull(Condition::and)
        val page = agentIdentityRepository.pageByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = AgentIdentityRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        )
        val applicationUuids = agentIdentityRepository.applicationUuidsByIds(
            page.data.mapNotNull { it.applicationId }.toSet()
        )
        val resps = page.data.map { toResp(it, it.applicationId?.let(applicationUuids::get)) }
        return PageResult.of(resps, page.pagination.total, page.pagination.page, page.pagination.size)
    }

    // ========== 元数据更新与生命周期 ==========

    @Transactional
    override fun update(uuid: String, request: UpdateAgentIdentityReq): AgentIdentityResp? {
        val entity = agentIdentityRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $uuid")
        val parsed = parseOrThrow(entity.aic ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "登记行缺少 AIC"))

        val requestedOntology = request.ontologyAic
        if (requestedOntology != null) {
            throwError(
                should = parsed.type != AicType.ENTITY,
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "本体 AIC 登记不需要再指定本体: ${entity.aic}"
            )
            val ontology = parseOrThrow(requestedOntology, "本体 AIC")
            throwError(
                should = ontology.type != AicType.ONTOLOGY || !sameOntologyLineage(parsed, ontology),
                errorCode = ErrorCodeEnum.VALIDATION_ERROR,
                "本体 AIC 与实体 AIC 的码段归属不一致: $requestedOntology"
            )
            entity.ontologyAic = AicCodec.normalize(requestedOntology)
        }
        request.aicIssuer?.let { entity.aicIssuer = AicCodec.normalize(it) }
        request.caiSerial?.let { entity.caiSerial = it }
        request.caiNotAfter?.let { entity.caiNotAfter = it }
        entity.updatedBy = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        entity.updatedAt = OffsetDateTime.now()

        agentIdentityRepository.update(entity)
        return toRespWithApplication(entity)
    }

    @Transactional
    override fun suspend(uuid: String): AgentIdentityResp? {
        val entity = requireLive(uuid)
        throwError(
            should = entity.aicStatus !in setOf(
                AgentIdentityEntity.STATUS_REGISTERED,
                AgentIdentityEntity.STATUS_PENDING
            ),
            errorCode = ErrorCodeEnum.BUSINESS_ERROR,
            "当前状态不可锁定: ${entity.aicStatus}"
        )
        return transition(entity, AgentIdentityEntity.STATUS_SUSPENDED, revokedAt = null)
    }

    @Transactional
    override fun resume(uuid: String): AgentIdentityResp? {
        val entity = requireLive(uuid)
        throwError(
            should = entity.aicStatus != AgentIdentityEntity.STATUS_SUSPENDED,
            errorCode = ErrorCodeEnum.BUSINESS_ERROR,
            "仅锁定状态可解锁: ${entity.aicStatus}"
        )
        return transition(entity, AgentIdentityEntity.STATUS_REGISTERED, revokedAt = null)
    }

    @Transactional
    override fun revoke(uuid: String): AgentIdentityResp? {
        val entity = requireLive(uuid)
        throwError(
            should = entity.aicStatus == AgentIdentityEntity.STATUS_REVOKED,
            errorCode = ErrorCodeEnum.BUSINESS_ERROR,
            "AIC 已注销: ${entity.aic}"
        )
        return transition(entity, AgentIdentityEntity.STATUS_REVOKED, revokedAt = OffsetDateTime.now())
    }

    @Transactional
    override fun delete(uuid: String): Boolean {
        val entity = agentIdentityRepository.findByUuid(uuid) ?: return false
        logger.info("软删除 AIC 登记: uuid={}, aic={}", uuid, entity.aic)
        agentIdentityRepository.softDelete(
            entity.id ?: return false,
            SecurityUtils.getCurrentUserId()?.toLongOrNull()
        )
        return true
    }

    // ========== 私有工具 ==========

    private fun requireLive(uuid: String): AgentIdentityEntity =
        agentIdentityRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "AIC 登记不存在: $uuid")

    private fun transition(
        entity: AgentIdentityEntity,
        status: String,
        revokedAt: OffsetDateTime?
    ): AgentIdentityResp {
        val currentUserId = SecurityUtils.getCurrentUserId()?.toLongOrNull()
        logger.info(
            "AIC 生命周期流转: aic={}, {} -> {}",
            entity.aic, entity.aicStatus, status
        )
        agentIdentityRepository.updateStatus(entity.id!!, status, revokedAt, currentUserId)
        entity.aicStatus = status
        entity.aicRevokedAt = revokedAt
        // AIC 生命周期事件（Task 9）：仅 REGISTERED / REVOKED 单发；SUSPENDED 不单发——
        // agent 侧语义由下方 link 同步链路以 `agent.suspended` 承载（计划裁定：不双发）。
        // 事件上下文全部自带，AFTER_COMMIT 监听器在不同线程消费。
        when (status) {
            AgentIdentityEntity.STATUS_REGISTERED -> eventPublisher?.publishEvent(
                aicLifecycleEvent(entity, EVENT_AIC_REGISTERED)
            )
            AgentIdentityEntity.STATUS_REVOKED -> eventPublisher?.publishEvent(
                aicLifecycleEvent(entity, EVENT_AIC_REVOKED)
            )
        }
        // AIC → lifecycle 强制同步（AgentServiceImpl.syncFromAic 矩阵：REVOKED→RETIRED
        // 全联动，SUSPENDED/REJECTED→SUSPENDED；同事务，同步失败则 AIC 流转一并回滚）
        entity.uuid?.let { agentLifecycleLink?.onAicTransition(it, status) }
        return toRespWithApplication(entity)
    }

    /**
     * AIC 生命周期事件组装：上下文全部自带（禁 ThreadLocal 依赖，监听器在不同线程消费）。
     * owner uuid 由内部 id 反解（仅用于事件，缺省为空）。
     */
    private fun aicLifecycleEvent(entity: AgentIdentityEntity, eventType: String): AgentLifecycleEvent =
        AgentLifecycleEvent(
            eventType = eventType,
            agentId = entity.uuid ?: "",
            agentCode = entity.agentCode,
            tenantId = entity.tenantId ?: RequestContext.getTenantId() ?: 0L,
            tenantCode = RequestContext.getTenantCode(),
            spaceId = RequestContext.getSpaceId() ?: 0L,
            ownerTeamUuid = entity.ownerTeamId?.let(agentIdentityRepository::ownerTeamUuidById),
            ownerUserUuid = entity.ownerUserId?.let(agentIdentityRepository::ownerUserUuidById)
        )

    private fun parseOrThrow(raw: String, label: String = "智能体身份码"): ParsedAic {
        val result = AicCodec.validateStructure(raw)
        return when (result) {
            is AicStructureResult.Valid -> result.aic
            is AicStructureResult.Invalid ->
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "$label 格式非法: ${result.reason}")
        }
    }

    /** 实体 AIC 与本体 AIC 是否同源（L1~L8 一致） */
    private fun sameOntologyLineage(entity: ParsedAic, ontology: ParsedAic): Boolean =
        ontology.prefix == entity.prefix &&
            ontology.version == entity.version &&
            ontology.arspCode == entity.arspCode &&
            ontology.providerCode == entity.providerCode &&
            ontology.ontologySerial == entity.ontologySerial

    /**
     * 唯一约束冲突 → 业务错误；其他数据访问异常原样上抛。
     * 双库（MySQL/PG）的唯一约束冲突消息均含约束名 uk_agent_identities_aic。
     */
    private fun throwDuplicateAic(aic: String, e: Exception): Nothing {
        val message = e.message ?: ""
        if (UNIQUE_CONSTRAINT_NAME in message) {
            throwError(ErrorCodeEnum.BUSINESS_ERROR, "智能体身份码已被登记（可能属于其他租户）: $aic")
        }
        throw e
    }

    private fun toRespWithApplication(entity: AgentIdentityEntity): AgentIdentityResp =
        toResp(entity, entity.applicationId?.let(agentIdentityRepository::applicationUuidById))

    private fun toResp(entity: AgentIdentityEntity, applicationUuid: String?): AgentIdentityResp {
        return AgentIdentityResp(
            id = entity.uuid,
            internalId = entity.id,
            aic = entity.aic,
            aicType = entity.aicType,
            aicStatus = entity.aicStatus,
            ontologyAic = entity.ontologyAic,
            aicIssuer = entity.aicIssuer,
            applicationId = applicationUuid,
            internalApplicationId = entity.applicationId,
            caiSerial = entity.caiSerial,
            caiNotAfter = entity.caiNotAfter,
            source = entity.source,
            registeredAt = entity.aicRegisteredAt,
            revokedAt = entity.aicRevokedAt,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    companion object {
        private const val UNIQUE_CONSTRAINT_NAME = "uk_agent_identities_aic"

        /** 事件类型：agent.aic-registered（Task 9 webhook 事件族，AIC 登记/解锁恢复时发布） */
        const val EVENT_AIC_REGISTERED = "agent.aic-registered"

        /** 事件类型：agent.aic-revoked（Task 9 webhook 事件族，AIC 注销时发布） */
        const val EVENT_AIC_REVOKED = "agent.aic-revoked"
    }
}
