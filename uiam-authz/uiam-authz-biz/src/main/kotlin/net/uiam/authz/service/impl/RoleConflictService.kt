package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.cache.CacheManager
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.RoleConflictEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import net.uiam.authz.domain.req.CreateRoleConflictReq
import net.uiam.authz.domain.req.UpdateRoleConflictReq
import net.uiam.authz.domain.resp.RoleConflictResp
import net.uiam.authz.repository.RoleConflictRepository
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.search.RoleConflictRsqlFilterAdapter
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 角色互斥约束管理服务（RBAC2 SoD）
 *
 * 角色以 uuid 引用，落库为内部 id + 规范序（roleA < roleB）；
 * 角色对创建后不可改（改语义=删旧建新），类型/说明/启用可更新。
 * 写路径统一 evict `authz:role-conflicts` 缓存区域。
 *
 * 系统级全局约束（tenant_id=0）暂不开放 API 创建（避免越权定义跨租户约束的
 * 权限问题），需要时经种子数据下发；租户局部约束与全局约束并存时按对分别生效。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class RoleConflictService(
    private val roleConflictRepository: RoleConflictRepository,
    private val roleRepository: RoleRepository,
    private val cacheManager: CacheManager,
) {

    private val logger = LoggerFactory.getLogger(RoleConflictService::class.java)

    open fun create(req: CreateRoleConflictReq): RoleConflictResp {
        val tenantId = RequestContext.requireTenantId()
        val type = resolveTypeOrThrow(req.conflictType)
        val roleA = resolveVisibleRoleOrThrow(req.roleAUuid)
        val roleB = resolveVisibleRoleOrThrow(req.roleBUuid)
        val (lowId, highId) = canonicalPair(roleA, roleB)
        throwError(
            should = roleConflictRepository.countByPair(tenantId, lowId, highId) > 0,
            errorCode = ErrorCodeEnum.ROLE_CONFLICT_DUPLICATED,
            message = "该角色对的互斥约束已存在: ${roleA.code} / ${roleB.code}",
        )
        val entity = roleConflictRepository.insert(
            RoleConflictEntity(
                tenantId = tenantId,
                roleIdA = lowId,
                roleIdB = highId,
                conflictType = type.code,
                description = req.description?.trim(),
                enabled = true,
                createdBy = RequestContext.getUserId(),
                updatedBy = RequestContext.getUserId(),
            )
        )
        evictCache()
        return toResp(entity, briefsOf(listOf(entity)))
    }

    open fun update(uuid: String, req: UpdateRoleConflictReq): RoleConflictResp {
        val existing = requireEntity(uuid)
        existing.conflictType = resolveTypeOrThrow(req.conflictType).code
        existing.description = req.description?.trim()
        existing.enabled = req.enabled
        existing.updatedBy = RequestContext.getUserId()
        val updated = roleConflictRepository.update(existing)
        evictCache()
        return toResp(updated, briefsOf(listOf(updated)))
    }

    open fun delete(uuid: String) {
        val existing = requireEntity(uuid)
        roleConflictRepository.delete(existing.id ?: throwError(ErrorCodeEnum.SYSTEM_ERROR, "约束内部ID缺失: $uuid"))
        evictCache()
    }

    open fun getByUuid(uuid: String): RoleConflictResp? {
        val entity = roleConflictRepository.findByUuid(uuid) ?: return null
        return toResp(entity, briefsOf(listOf(entity)))
    }

    open fun list(
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<RoleConflictResp> {
        val extra = listOfNotNull(
            RoleConflictRsqlFilterAdapter.parse(filter),
            RoleConflictRsqlFilterAdapter.keyword(q),
        ).reduceOrNull { acc, next -> acc.and(next) }
        val page = roleConflictRepository.pageByFilter(
            extraCondition = extra,
            orderBy = RoleConflictRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize,
        )
        if (page.data.isEmpty()) {
            return PageResult(emptyList(), page.pagination)
        }
        val briefs = briefsOf(page.data)
        return PageResult(page.data.map { toResp(it, briefs) }, page.pagination)
    }

    // ================================ 内部 ================================

    private fun requireEntity(uuid: String): RoleConflictEntity {
        return roleConflictRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_NOT_FOUND, "角色互斥约束不存在: $uuid")
    }

    private fun resolveTypeOrThrow(raw: String): RoleConflictTypeEnum {
        return RoleConflictTypeEnum.fromCode(raw)
            ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID, "非法约束类型（应为 SSD/DSD）: $raw")
    }

    /**
     * 按 uuid 解析角色并校验可见性（本租户角色或 tenant_id=0 内置全局角色）。
     * 走无租户谓词的 findByUuid 再显式校验，避免 andTenantIdIfScoped 对
     * authz_roles（无全局哨兵）漏掉内置角色。
     */
    private fun resolveVisibleRoleOrThrow(roleUuid: String): RoleEntity {
        val role = roleRepository.findByUuid(roleUuid)
            ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID, "角色不存在: $roleUuid")
        val tenantId = RequestContext.requireTenantId()
        throwError(
            should = role.tenantId != 0L && role.tenantId != tenantId,
            errorCode = ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID,
            message = "角色不属于当前租户，不能引用: ${role.code}",
        )
        return role
    }

    /** 规范序（无序对 → 有序存储）：小 id 在前；同角色自冲突拒绝。 */
    private fun canonicalPair(a: RoleEntity, b: RoleEntity): Pair<Long, Long> {
        val idA = a.id ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID, "角色缺少内部ID: ${a.uuid}")
        val idB = b.id ?: throwError(ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID, "角色缺少内部ID: ${b.uuid}")
        throwError(
            should = idA == idB,
            errorCode = ErrorCodeEnum.ROLE_CONFLICT_ROLES_INVALID,
            message = "互斥约束的两个角色不能相同: ${a.code}",
        )
        return if (idA < idB) idA to idB else idB to idA
    }

    /** 批量解析角色简引用（一次查询；已删除角色解析不到 → brief 为 null 展示）。 */
    private fun briefsOf(entities: List<RoleConflictEntity>): Map<Long, RoleConflictResp.RoleBrief> {
        val roleIds = entities.flatMap { listOfNotNull(it.roleIdA, it.roleIdB) }.distinct()
        if (roleIds.isEmpty()) {
            return emptyMap()
        }
        return roleRepository.findRolesByIdsForBinding(roleIds).associate { role ->
            requireNotNull(role.id) to RoleConflictResp.RoleBrief(uuid = role.uuid, code = role.code, name = role.name)
        }
    }

    private fun evictCache() {
        cacheManager.getCache("authz:role-conflicts")?.clear()
        logger.debug("evicted role-conflicts cache region")
    }

    private fun toResp(
        entity: RoleConflictEntity,
        briefs: Map<Long, RoleConflictResp.RoleBrief>,
    ): RoleConflictResp = RoleConflictResp(
        uuid = entity.uuid,
        conflictType = entity.conflictType,
        roleA = entity.roleIdA?.let { briefs[it] },
        roleB = entity.roleIdB?.let { briefs[it] },
        description = entity.description,
        enabled = entity.enabled,
        createdAt = entity.createdAt,
    )
}
