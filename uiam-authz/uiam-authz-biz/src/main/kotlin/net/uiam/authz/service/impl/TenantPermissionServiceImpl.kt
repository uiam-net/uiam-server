package net.uiam.authz.service.impl

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authz.domain.entity.PermissionEntity
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.req.PermissionDescriptionApplyReq
import net.uiam.authz.domain.req.PermissionUpdateReq
import net.uiam.authz.domain.resp.PermissionBatchImportResp
import net.uiam.authz.domain.resp.PermissionDescriptionApplyResp
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.authz.repository.PermissionRepository
import net.uiam.authz.repository.RolePermissionRepository
import net.uiam.authz.search.PermissionRsqlFilterAdapter
import net.uiam.authz.service.PermissionCacheManagementService
import org.slf4j.LoggerFactory
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.core.exception.throwError
import net.uiam.core.repository.TenantRepository
import net.uiam.core.repository.SpaceRepository
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthzPermissions
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 租户权限服务实现
 */
@Service
open class TenantPermissionServiceImpl(
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    private val permissionRepository: PermissionRepository,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val dsl: DSLContext,
    private val rolePermissionRepository: RolePermissionRepository,
    private val permissionCacheManagementService: PermissionCacheManagementService
) : ITenantPermissionService {

    private val logger = LoggerFactory.getLogger(TenantPermissionServiceImpl::class.java)

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthzPermissions.AUTHZ_PERMISSIONS
    private val permissionsTable = t
    private val permissionFields = arrayOf(
        t.ID,
        t.UUID,
        t.TENANT_ID,
        t.SPACE_ID,
        t.CODE,
        t.NAME,
        t.DESCRIPTION,
        t.PARENT_ID,
        t.TYPE,
        t.CATEGORY,
        t.PATH,
        t.METHOD,
        t.SORT_ORDER,
        t.IS_SYSTEM,
        t.STATUS,
        t.DELETED_AT,
        t.CREATED_AT,
        t.UPDATED_AT
    )

    override fun getTenantPermissions(
        current: Int,
        size: Int,
        keyword: String?,
        type: String?,
        status: Int?
    ): PageResult<PermissionResp> {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        val conditions = mutableListOf<Condition>(
            t.TENANT_ID.eq(tenantId),
            t.SPACE_ID.eq(spaceId),
            t.DELETED_AT.isNull
        )
        if (!keyword.isNullOrBlank()) {
            val normalized = "%${keyword.trim()}%"
            conditions += t.CODE.like(normalized).or(t.NAME.like(normalized))
        }
        if (!type.isNullOrBlank()) {
            conditions += t.TYPE.eq(type)
        }
        if (status != null) {
            conditions += t.STATUS.eq(status.toShort())
        }

        val where = conditions.fold(DSL.trueCondition(), Condition::and)

        return dsl.pageSelect(
            permissionsTable, where,
            listOf(t.SORT_ORDER.asc(), t.CREATED_AT.desc()),
            current.toLong(), size.toLong(), ::mapPermission, *permissionFields
        ).map(::toResp)
    }

    override fun pageByFilter(
        tenantId: Long,
        spaceId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<PermissionResp> {
        logger.info("查询空间权限列表(rsql): tenantId={}, spaceId={}, page={}, size={}", tenantId, spaceId, pageNum, pageSize)

        // filter/q 编译为 DB 侧谓词；tenant + space + 软删基线由仓储层强制追加
        val extra = listOfNotNull(
            PermissionRsqlFilterAdapter.parse(filter),
            PermissionRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }

        return permissionRepository.pagePermissionsBySpaceFilter(
            tenantId = tenantId,
            spaceId = spaceId,
            extraCondition = extra,
            orderBy = PermissionRsqlFilterAdapter.sort(sort),
            pageNum = pageNum,
            pageSize = pageSize
        ).map(::toResp)
    }

    override fun getTenantPermission(permissionId: String): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        return toResp(findPermissionEntity(permissionId, tenantId, spaceId))
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun createTenantPermission(request: PermissionCreateReq): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        val existing = permissionRepository.findAllByConditions(
            listOf(
                t.TENANT_ID.eq(tenantId),
                t.SPACE_ID.eq(spaceId),
                t.CODE.eq(request.code),
                t.DELETED_AT.isNull
            )
        ).firstOrNull()
        if (existing != null) {
            throwError(ErrorCodeEnum.PERMISSION_ALREADY_EXISTS, "权限代码已存在")
        }

        val now = OffsetDateTime.now()
        val inferred = inferResourceTypeAndAction(request.code)
        val permission = PermissionEntity(
            id = snowflakeIdGenerator.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = spaceId,
            code = request.code,
            name = request.name,
            type = request.type,
            category = request.category ?: "custom",
            parentId = request.parentId?.let { resolvePermissionInternalId(it, tenantId, spaceId) },
            path = request.path,
            method = request.method,
            description = request.description,
            sortOrder = request.sortOrder,
            status = 1,
            isSystem = false,
            createdAt = now,
            updatedAt = now
        )

        dsl.insertInto(permissionsTable)
            .set(t.ID, permission.id)
            .set(t.UUID, permission.uuid)
            .set(t.TENANT_ID, permission.tenantId)
            .set(t.SPACE_ID, permission.spaceId)
            .set(t.CODE, permission.code)
            .set(t.NAME, permission.name)
            .set(t.DESCRIPTION, permission.description)
            .set(t.RESOURCE_TYPE, inferred.first)
            .set(t.ACTION, inferred.second)
            .set(t.TYPE, permission.type)
            .set(t.CATEGORY, permission.category)
            .set(t.PATH, permission.path)
            .set(t.METHOD, permission.method)
            .set(t.PARENT_ID, permission.parentId)
            .set(t.SORT_ORDER, permission.sortOrder)
            .set(t.IS_SYSTEM, permission.isSystem)
            .set(t.STATUS, permission.status.toShort())
            .set(t.CREATED_AT, toLocalDateTime(permission.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(permission.updatedAt))
            .execute()

        return toResp(permission)
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun batchImportPermissions(requests: List<PermissionCreateReq>): PermissionBatchImportResp {
        if (requests.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "导入清单不能为空")
        }
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        val items = requests.map { req ->
            val existing = permissionRepository.findAllByConditions(
                listOf(
                    t.TENANT_ID.eq(tenantId),
                    t.SPACE_ID.eq(spaceId),
                    t.CODE.eq(req.code),
                    t.DELETED_AT.isNull
                )
            ).firstOrNull()
            if (existing != null) {
                PermissionBatchImportResp.Item(
                    code = req.code,
                    status = "EXISTED",
                    permissionId = existing.uuid
                )
            } else {
                try {
                    val created = createTenantPermission(req)
                    PermissionBatchImportResp.Item(code = req.code, status = "CREATED", permissionId = created.id)
                } catch (e: tech.zhenbei.unilibs.rest.problem.ProblemException) {
                    logger.warn(
                        "批量导入权限单条失败: tenantId={}, spaceId={}, code={}, reason={}",
                        tenantId, spaceId, req.code, e.message
                    )
                    PermissionBatchImportResp.Item(code = req.code, status = "FAILED", message = e.message)
                }
            }
        }

        val created = items.count { it.status == "CREATED" }
        val existed = items.count { it.status == "EXISTED" }
        val failed = items.count { it.status == "FAILED" }
        logger.info(
            "批量导入权限完成: tenantId={}, spaceId={}, total={}, created={}, existed={}, failed={}",
            tenantId, spaceId, items.size, created, existed, failed
        )
        return PermissionBatchImportResp(
            total = items.size,
            created = created,
            existed = existed,
            failed = failed,
            items = items
        )
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun applyDescriptionSuggestions(request: PermissionDescriptionApplyReq): PermissionDescriptionApplyResp {
        if (request.items.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "应用清单不能为空")
        }
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()

        // 逐条复用 updateTenantPermission：tenant+space 作用域校验与系统权限拒绝天然生效；
        // 自调用不走代理、ProblemException 在事务边界前被捕获（与 batchImportPermissions 同型）。
        val items = request.items.map { item ->
            try {
                val updated = updateTenantPermission(
                    item.permissionId,
                    PermissionUpdateReq(description = item.description)
                )
                PermissionDescriptionApplyResp.Item(
                    permissionId = item.permissionId,
                    code = updated.code,
                    status = "UPDATED"
                )
            } catch (e: tech.zhenbei.unilibs.rest.problem.ProblemException) {
                logger.warn(
                    "应用权限描述单条失败: tenantId={}, spaceId={}, permissionId={}, reason={}",
                    tenantId, spaceId, item.permissionId, e.message
                )
                PermissionDescriptionApplyResp.Item(
                    permissionId = item.permissionId,
                    status = "FAILED",
                    message = e.message
                )
            }
        }
        val updated = items.count { it.status == "UPDATED" }
        val failed = items.count { it.status == "FAILED" }
        logger.info(
            "应用权限描述完成: tenantId={}, spaceId={}, total={}, updated={}, failed={}",
            tenantId, spaceId, items.size, updated, failed
        )
        return PermissionDescriptionApplyResp(total = items.size, updated = updated, failed = failed, items = items)
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun updateTenantPermission(permissionId: String, request: PermissionUpdateReq): PermissionResp {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        val permission = findPermissionEntity(permissionId, tenantId, spaceId)

        if (permission.isSystem) {
            throwError(ErrorCodeEnum.PERMISSION_UPDATE_DENIED, "系统权限不允许修改")
        }

        request.name?.let { permission.name = it }
        request.description?.let { permission.description = it }
        request.sortOrder?.let { permission.sortOrder = it }
        request.status?.let { permission.status = it }
        request.path?.let { permission.path = it }
        request.method?.let { permission.method = it }
        request.category?.let { permission.category = it }
        permission.updatedAt = OffsetDateTime.now()

        updatePermission(permission)
        return toResp(permission)
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun deleteTenantPermission(permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        val permission = findPermissionEntity(permissionId, tenantId, spaceId)

        if (permission.isSystem) {
            throwError(ErrorCodeEnum.PERMISSION_DELETE_DENIED, "系统权限不允许删除")
        }

        val childCount = dsl.fetchCount(
            dsl.selectOne()
                .from(permissionsTable)
                .where(t.PARENT_ID.eq(permission.id))
                .and(t.DELETED_AT.isNull)
        )
        if (childCount > 0) {
            throwError(ErrorCodeEnum.PERMISSION_HAS_CHILDREN, "请先删除子权限")
        }

        permission.deletedAt = OffsetDateTime.now()
        permission.updatedAt = permission.deletedAt
        updatePermission(permission)

        // 权限删除是终态（无恢复路径）：必须级联清掉指向它的全部角色挂链，否则角色的
        // 权限列表与生效权限集里残留死链（读取侧会看到"角色挂着不存在的权限"）。
        val permissionInternalId = permission.id
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "权限内部ID不存在: ${permission.uuid}")
        val removedLinks = rolePermissionRepository.deleteByPermissionId(permissionInternalId)
        if (removedLinks > 0) {
            logger.info(
                "删除权限已清理角色挂链: permissionId={}, permissionUuid={}, removedLinks={}",
                permissionInternalId, permission.uuid, removedLinks
            )
        }
        // 缓存全量失效放在 DB 更新之后：软删的权限必须立即停止授权，已缓存的
        // user:permissions / permission:check 否则还会按旧 code 继续放行到 TTL。
        permissionCacheManagementService.evictAll()
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun activateTenantPermission(permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        val permission = findPermissionEntity(permissionId, tenantId, spaceId)

        if (permission.isSystem) {
            throwError(ErrorCodeEnum.PERMISSION_UPDATE_DENIED, "系统权限不允许修改状态")
        }

        permission.status = 1
        permission.updatedAt = OffsetDateTime.now()
        updatePermission(permission)
    }

    @Transactional(rollbackFor = [Exception::class])
    override fun deactivateTenantPermission(permissionId: String) {
        val tenantId = RequestContext.requireTenantId()
        val spaceId = RequestContext.requireSpaceId()
        val permission = findPermissionEntity(permissionId, tenantId, spaceId)

        if (permission.isSystem) {
            throwError(ErrorCodeEnum.PERMISSION_UPDATE_DENIED, "系统权限不允许修改状态")
        }

        permission.status = 0
        permission.updatedAt = OffsetDateTime.now()
        updatePermission(permission)
    }

    private fun toResp(entity: PermissionEntity): PermissionResp {
        val permissionUuid = entity.uuid ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "权限UUID不存在: ${entity.id ?: "unknown"}")
        val tenantUuid = entity.tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
        val spaceUuid = entity.spaceId?.let { spaceRepository.findSpaceById(it)?.uuid }
        val parentUuid = entity.parentId?.let { permissionRepository.findById(it)?.uuid }

        return PermissionResp(
            id = permissionUuid,
            internalId = entity.id,
            tenantId = tenantUuid,
            internalTenantId = entity.tenantId,
            spaceId = spaceUuid,
            internalSpaceId = entity.spaceId,
            code = entity.code,
            name = entity.name,
            type = entity.type,
            category = entity.category,
            parentId = parentUuid,
            internalParentId = entity.parentId,
            path = entity.path,
            method = entity.method,
            description = entity.description,
            sortOrder = entity.sortOrder,
            status = entity.status,
            isSystem = entity.isSystem,
            childrenCount = 0,
            createdAt = entity.createdAt?.toLocalDateTime()
        )
    }

    private fun findPermissionEntity(permissionId: String, tenantId: Long, spaceId: Long): PermissionEntity {
        return permissionRepository.findByUuid(permissionId, tenantId, spaceId)
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "权限不存在")
    }

    private fun resolvePermissionInternalId(permissionUuid: String, tenantId: Long, spaceId: Long): Long {
        return findPermissionEntity(permissionUuid, tenantId, spaceId).id
            ?: throwError(ErrorCodeEnum.PERMISSION_NOT_FOUND, "权限内部ID不存在: $permissionUuid")
    }

    private fun updatePermission(permission: PermissionEntity) {
        dsl.update(permissionsTable)
            .set(t.NAME, permission.name)
            .set(t.DESCRIPTION, permission.description)
            .set(t.PARENT_ID, permission.parentId)
            .set(t.TYPE, permission.type)
            .set(t.CATEGORY, permission.category)
            .set(t.PATH, permission.path)
            .set(t.METHOD, permission.method)
            .set(t.SORT_ORDER, permission.sortOrder)
            .set(t.IS_SYSTEM, permission.isSystem)
            .set(t.STATUS, permission.status.toShort())
            .set(t.DELETED_AT, toLocalDateTime(permission.deletedAt))
            .set(t.UPDATED_AT, toLocalDateTime(permission.updatedAt))
            .where(t.ID.eq(permission.id))
            .execute()
    }

    private fun mapPermission(record: Record): PermissionEntity {
        return PermissionEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            type = record.get(t.TYPE),
            category = record.get(t.CATEGORY),
            parentId = record.get(t.PARENT_ID),
            path = record.get(t.PATH),
            method = record.get(t.METHOD),
            description = record.get(t.DESCRIPTION),
            sortOrder = record.get(t.SORT_ORDER) ?: 0,
            status = record.get(t.STATUS)?.toInt() ?: 1,
            isSystem = record.get(t.IS_SYSTEM) ?: false,
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun inferResourceTypeAndAction(code: String): Pair<String, String> {
        val parts = code.split(':').filter { it.isNotBlank() }
        if (parts.size >= 2) {
            return parts[parts.lastIndex - 1] to parts.last()
        }
        return code to "view"
    }

    private fun toLocalDateTime(value: OffsetDateTime?): LocalDateTime? {
        return value?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
