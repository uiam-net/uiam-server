package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.AclEntryEntity
import net.uiam.authz.domain.enums.PolicyEffectEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.domain.req.CreateAclEntryReq
import net.uiam.authz.domain.req.UpdateAclEntryReq
import net.uiam.authz.domain.resp.AclEntryResp
import net.uiam.authz.domain.resp.AuthzSpaceBrief
import net.uiam.authz.repository.AclEntryRepository
import net.uiam.authz.repository.SpaceAuthzModelRepository
import net.uiam.authz.search.AclEntryRsqlFilterAdapter
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.authz.service.IAclEntryService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipBaseService
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * ACL 条目管理服务实现（多模型权限系统）
 *
 * 主体 uuid 在服务端解析为内部 id（IMembershipBaseService）；
 * 写路径统一 evict `authz:acl-entries` 缓存（按资源键）。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class AclEntryServiceImpl(
    private val aclEntryRepository: AclEntryRepository,
    private val spaceAuthzModelRepository: SpaceAuthzModelRepository,
    private val membershipService: IMembershipBaseService,
    private val cacheManager: CacheManager,
    private val membershipRepository: MembershipRepository,
    private val spaceRepository: SpaceRepository,
) : IAclEntryService {

    private val logger = LoggerFactory.getLogger(AclEntryServiceImpl::class.java)

    override fun create(req: CreateAclEntryReq): AclEntryResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.getSpaceId()
        val subjectType = SubjectTypeEnum.fromString(req.subjectType)
            ?: throwError(ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED, "非法主体类型: ${req.subjectType}")
        val effect = PolicyEffectEnum.fromString(req.effect)
            ?: throwError(ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED, "非法效果值（应为 PERMIT/DENY）: ${req.effect}")
        val membership = membershipService.getByUuid(req.subjectUuid)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "主体成员不存在: ${req.subjectUuid}")
        val entity = aclEntryRepository.insert(
            AclEntryEntity(
                tenantId = tenantId,
                spaceId = spaceId,
                resourceType = req.resourceType.trim(),
                resourceUuid = req.resourceUuid.trim(),
                subjectType = subjectType.name,
                subjectId = membership.internalId,
                action = req.action.trim(),
                effect = effect.name,
                expiresAt = req.expiresAt,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        evictCache(
            tenantId, spaceId,
            requireNotNull(entity.resourceType), requireNotNull(entity.resourceUuid),
        )
        return toResp(entity)
    }

    override fun update(uuid: String, req: UpdateAclEntryReq): AclEntryResp {
        val existing = requireEntity(uuid)
        val effect = PolicyEffectEnum.fromString(req.effect)
            ?: throwError(ErrorCodeEnum.AUTHZ_MODEL_UNSUPPORTED, "非法效果值（应为 PERMIT/DENY）: ${req.effect}")
        existing.action = req.action.trim()
        existing.effect = effect.name
        existing.expiresAt = req.expiresAt
        existing.updatedBy = RequestContext.getUserId()
        val updated = aclEntryRepository.update(existing)
        evictCache(
            requireNotNull(existing.tenantId), existing.spaceId,
            requireNotNull(existing.resourceType), requireNotNull(existing.resourceUuid),
        )
        return toResp(updated)
    }

    override fun delete(uuid: String) {
        val existing = requireEntity(uuid)
        aclEntryRepository.softDelete(existing.id ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "ACL 条目内部ID缺失"), RequestContext.getUserId())
        evictCache(
            requireNotNull(existing.tenantId), existing.spaceId,
            requireNotNull(existing.resourceType), requireNotNull(existing.resourceUuid),
        )
    }

    override fun getByUuid(uuid: String): AclEntryResp? {
        return aclEntryRepository.findByUuid(uuid)?.let(::toResp)
    }

    override fun list(
        spaceUuid: String?,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<AclEntryResp> {
        // 作用域筛选：uuid → 内部 id（§9.6 入参 uuid 化）；null=全部作用域
        val scopeSpace = spaceUuid?.let { uuid ->
            spaceRepository.findSpaceByUuid(uuid)
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "筛选空间不存在: $uuid")
        }
        val extra = listOfNotNull(
            AclEntryRsqlFilterAdapter.parse(filter),
            AclEntryRsqlFilterAdapter.keyword(q),
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = aclEntryRepository.pageByFilter(
            scopeCondition = aclEntryRepository.scopeConditionOf(scopeSpace?.id),
            extraCondition = extra,
            orderBy = AclEntryRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize,
        )
        // 批量解析主体与空间简引（§9.2：批量 IN 避免 N+1）
        val memberships = membershipRepository.findMembershipsByIds(
            page.data.mapNotNull { it.subjectId }.distinct()
        ).associateBy { it.id }
        val spaceUuids = spaceAuthzModelRepository.findSpaceUuidByIds(
            page.data.mapNotNull { it.spaceId }.distinct()
        )
        return PageResult(
            page.data.map { toResp(it, memberships, spaceUuids[it.spaceId]) },
            page.pagination,
        )
    }

    // ================================ 内部 ================================

    private fun requireEntity(uuid: String): AclEntryEntity {
        val entity = aclEntryRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ACL_ENTRY_NOT_FOUND, "ACL 条目不存在: $uuid")
        return entity.checked()
    }

    /** DB NOT NULL 列的非空收口（elvis + INTERNAL，替代 `!!`，见 AGENTS Kotlin 约定） */
    private fun AclEntryEntity.checked(): AclEntryEntity {
        val id = id ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "ACL 条目内部ID缺失: $uuid")
        val tenantId = tenantId ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "ACL 条目租户ID缺失: $uuid")
        val resourceType = resourceType ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "ACL 条目资源类型缺失: $uuid")
        val resourceUuid = resourceUuid ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "ACL 条目资源uuid缺失: $uuid")
        return this
    }

    private fun evictCache(tenantId: Long, spaceId: Long?, resourceType: String, resourceUuid: String) {
        cacheManager.getCache("authz:acl-entries")
            ?.evict("$tenantId:${spaceId ?: 0}:$resourceType:$resourceUuid")
        logger.debug("evicted acl entry cache: tenantId={}, spaceId={}, resource={}:{}",
            tenantId, spaceId, resourceType, resourceUuid)
    }

    private fun toResp(entity: AclEntryEntity): AclEntryResp {
        val membership = entity.subjectId?.let { membershipService.getById(it) }
        val subject = membership?.let {
            AclEntryResp.SubjectBrief(uuid = it.id, username = it.username)
        }
        return toResp(
            entity,
            subject,
            entity.spaceId?.let(spaceAuthzModelRepository::findSpaceUuidById),
        )
    }

    /** 批量组装（list 路径）：memberships 以内部 id 键控（实体），可含 null 查无项 */
    private fun toResp(
        entity: AclEntryEntity,
        memberships: Map<Long?, net.uiam.core.domain.entity.MembershipEntity?>,
        spaceUuid: String?,
    ): AclEntryResp = toResp(entity, entity.subjectId?.let(memberships::get)?.let {
        AclEntryResp.SubjectBrief(uuid = it.uuid, username = it.username)
    }, spaceUuid)

    private fun toResp(
        entity: AclEntryEntity,
        subject: AclEntryResp.SubjectBrief?,
        spaceUuid: String?,
    ): AclEntryResp {
        return AclEntryResp(
            uuid = entity.uuid,
            space = spaceUuid?.let { AuthzSpaceBrief(uuid = it) },
            resourceType = entity.resourceType,
            resourceUuid = entity.resourceUuid,
            subjectType = entity.subjectType,
            subject = subject,
            action = entity.action,
            effect = entity.effect,
            expiresAt = entity.expiresAt,
            createdAt = entity.createdAt,
        )
    }
}
