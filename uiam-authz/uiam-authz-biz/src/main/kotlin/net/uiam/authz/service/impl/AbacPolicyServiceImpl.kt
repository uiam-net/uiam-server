package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.AbacPolicyEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.PolicyEffectEnum
import net.uiam.authz.domain.req.CreateAbacPolicyReq
import net.uiam.authz.domain.req.UpdateAbacPolicyReq
import net.uiam.authz.domain.resp.AbacPolicyResp
import net.uiam.authz.domain.resp.AuthzSpaceBrief
import net.uiam.authz.engine.abac.AbacConditionEvaluator
import net.uiam.authz.repository.AbacPolicyRepository
import net.uiam.authz.repository.SpaceAuthzModelRepository
import net.uiam.authz.search.AbacPolicyRsqlFilterAdapter
import net.uiam.core.repository.SpaceRepository
import net.uiam.authz.service.IAbacPolicyService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * ABAC 策略管理服务实现（多模型权限系统）
 *
 * 作用域约定：请求上下文有空间 → 空间策略；无空间 → 租户全局（space_id NULL）。
 * 写路径统一 evict `authz:abac-policies` 缓存。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class AbacPolicyServiceImpl(
    private val abacPolicyRepository: AbacPolicyRepository,
    private val spaceAuthzModelRepository: SpaceAuthzModelRepository,
    private val conditionEvaluator: AbacConditionEvaluator,
    private val cacheManager: CacheManager,
    private val spaceRepository: SpaceRepository,
) : IAbacPolicyService {

    private val logger = LoggerFactory.getLogger(AbacPolicyServiceImpl::class.java)

    override fun create(req: CreateAbacPolicyReq): AbacPolicyResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
        validateEffect(req.effect)
        validateConditionOrThrow(req.condition)
        throwError(
            should = abacPolicyRepository.countBySpaceAndName(tenantId, spaceId, req.name) > 0,
            errorCode = ErrorCodeEnum.ABAC_POLICY_NAME_DUPLICATED,
            message = "策略名已存在: ${req.name}",
        )
        val entity = abacPolicyRepository.insert(
            AbacPolicyEntity(
                tenantId = tenantId,
                spaceId = spaceId,
                name = req.name.trim(),
                description = req.description?.trim(),
                effect = req.effect.uppercase(),
                action = req.action.trim(),
                resourceType = req.resourceType?.trim(),
                condition = req.condition?.trim(),
                enabled = req.enabled,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        evictCache(tenantId, spaceId)
        return toResp(entity)
    }

    override fun update(uuid: String, req: UpdateAbacPolicyReq): AbacPolicyResp {
        val existing = requireEntity(uuid)
        val tenantId = existing.tenantId
            ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "策略租户ID缺失: $uuid")
        validateEffect(req.effect)
        validateConditionOrThrow(req.condition)
        throwError(
            should = abacPolicyRepository.countBySpaceAndName(
                tenantId, existing.spaceId, req.name.trim(), excludeUuid = uuid
            ) > 0,
            errorCode = ErrorCodeEnum.ABAC_POLICY_NAME_DUPLICATED,
            message = "策略名已存在: ${req.name}",
        )
        existing.name = req.name.trim()
        existing.description = req.description?.trim()
        existing.effect = req.effect.uppercase()
        existing.action = req.action.trim()
        existing.resourceType = req.resourceType?.trim()
        existing.condition = req.condition?.trim()
        existing.enabled = req.enabled
        existing.updatedBy = RequestContext.getUserId()
        val updated = abacPolicyRepository.update(existing)
        evictCache(tenantId, existing.spaceId)
        return toResp(updated)
    }

    override fun delete(uuid: String) {
        val existing = requireEntity(uuid)
        val id = existing.id ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "策略内部ID缺失: $uuid")
        abacPolicyRepository.softDelete(id, RequestContext.getUserId())
        evictCache(requireNotNull(existing.tenantId), existing.spaceId)
    }

    override fun getByUuid(uuid: String): AbacPolicyResp? {
        return abacPolicyRepository.findByUuid(uuid)?.let(::toResp)
    }

    override fun list(
        spaceUuid: String?,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AbacPolicyResp> {
        // 作用域筛选：uuid → 内部 id（§9.6 入参 uuid 化）；null=全部作用域
        val scopeSpace = spaceUuid?.let { uuid ->
            spaceRepository.findSpaceByUuid(uuid)
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "筛选空间不存在: $uuid")
        }
        val extra = listOfNotNull(
            AbacPolicyRsqlFilterAdapter.parse(filter),
            AbacPolicyRsqlFilterAdapter.keyword(q),
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = abacPolicyRepository.pageByFilter(
            scopeCondition = abacPolicyRepository.scopeConditionOf(scopeSpace?.id),
            extraCondition = extra,
            orderBy = AbacPolicyRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize,
        )
        // 批量解析空间简引（§9.2：批量 IN 避免 N+1）
        val spaceUuids = spaceAuthzModelRepository.findSpaceUuidByIds(
            page.data.mapNotNull { it.spaceId }.distinct()
        )
        return PageResult(
            page.data.map { toResp(it, spaceUuids[it.spaceId]) },
            page.pagination,
        )
    }

    override fun validateCondition(condition: String): List<String> {
        return conditionEvaluator.validate(condition)
    }

    // ================================ 内部 ================================

    private fun requireEntity(uuid: String): AbacPolicyEntity {
        return abacPolicyRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ABAC_POLICY_NOT_FOUND, "ABAC 策略不存在: $uuid")
    }

    private fun validateEffect(effect: String) {
        throwError(
            should = PolicyEffectEnum.fromString(effect) == null,
            errorCode = ErrorCodeEnum.ABAC_POLICY_CONDITION_INVALID,
            message = "非法效果值（应为 PERMIT/DENY/REQUIRE_APPROVAL）: $effect",
        )
    }

    private fun validateConditionOrThrow(condition: String?) {
        if (condition.isNullOrBlank()) {
            return
        }
        val errors = conditionEvaluator.validate(condition)
        throwError(
            should = errors.isNotEmpty(),
            errorCode = ErrorCodeEnum.ABAC_POLICY_CONDITION_INVALID,
            message = "条件表达式非法: ${errors.joinToString("; ")}",
        )
    }

    private fun evictCache(tenantId: Long, spaceId: Long?) {
        cacheManager.getCache("authz:abac-policies")?.evict("$tenantId:${spaceId ?: 0}")
        logger.debug("evicted abac policy cache: tenantId={}, spaceId={}", tenantId, spaceId)
    }

    private fun toResp(entity: AbacPolicyEntity): AbacPolicyResp {
        return toResp(entity, entity.spaceId?.let(spaceAuthzModelRepository::findSpaceUuidById))
    }

    private fun toResp(entity: AbacPolicyEntity, spaceUuid: String?): AbacPolicyResp {
        return AbacPolicyResp(
            uuid = entity.uuid,
            space = spaceUuid?.let { AuthzSpaceBrief(uuid = it) },
            name = entity.name,
            description = entity.description,
            effect = entity.effect,
            action = entity.action,
            resourceType = entity.resourceType,
            condition = entity.condition,
            enabled = entity.enabled,
            createdAt = entity.createdAt,
        )
    }

}
