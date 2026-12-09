package net.uiam.core.service.impl

import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.SystemConfigEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SystemConfigRepository
import net.uiam.core.service.CreateSystemConfigReq
import net.uiam.core.service.ISystemConfigService
import net.uiam.core.service.UpdateSystemConfigReq
import tech.zhenbei.unilibs.rest.pagination.PageResult
import org.jooq.Condition
import org.jooq.SortField
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional

/**
 * 系统配置 Service 实现
 *
 * 默认 scope：
 * - 系统租户上下文：tenantId=0、spaceId=0（系统级配置）
 * - 租户上下文：使用 RequestContext 的 tenantId/spaceId（空间隔离）
 *
 * @author UIAM Team
 */
@Service
open class SystemConfigServiceImpl(
    private val repository: SystemConfigRepository
) : ISystemConfigService {

    @Transactional
    override fun create(req: CreateSystemConfigReq): SystemConfigEntity {
        val (tenantId, spaceId) = currentScope()
        // 唯一性校验（tenant_id + space_id + config_key）
        repository.findByKey(tenantId, spaceId, req.configKey)?.let {
            throwError(ErrorCodeEnum.SYSTEM_CONFIG_KEY_DUPLICATED, "配置键已存在: ${req.configKey}")
        }
        val entity = SystemConfigEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            category = req.category,
            configKey = req.configKey,
            configValue = req.configValue,
            valueType = req.valueType,
            description = req.description,
            isSystem = 0,
            visible = req.visible,
            status = req.status,
            createdBy = RequestContext.getUserId()?.toString(),
            updatedBy = RequestContext.getUserId()?.toString()
        )
        repository.insert(entity)
        return entity
    }

    @Transactional
    override fun update(id: Long, req: UpdateSystemConfigReq): SystemConfigEntity {
        val entity = getById(id)
        req.category?.let { entity.category = it }
        req.configValue?.let { entity.configValue = it }
        req.valueType?.let { entity.valueType = it }
        req.description?.let { entity.description = it }
        req.visible?.let { entity.visible = it }
        req.status?.let { entity.status = it }
        entity.updatedBy = RequestContext.getUserId()?.toString()
        repository.update(entity)
        return entity
    }

    @Transactional
    override fun delete(id: Long) {
        val entity = getById(id)
        // 系统内置配置不可删除
        if (entity.isSystem == 1) {
            throwError(ErrorCodeEnum.SYSTEM_CONFIG_SYSTEM_IMMUTABLE)
        }
        repository.softDelete(id, RequestContext.getUserId()?.toString())
    }

    override fun getById(id: Long): SystemConfigEntity =
        repository.findById(id) ?: throwError(ErrorCodeEnum.SYSTEM_CONFIG_NOT_FOUND, "配置不存在: $id")

    override fun getByUuid(uuid: String): SystemConfigEntity =
        repository.findByUuid(uuid) ?: throwError(ErrorCodeEnum.SYSTEM_CONFIG_NOT_FOUND, "配置不存在: $uuid")

    override fun getByKey(key: String): SystemConfigEntity? {
        val (tenantId, spaceId) = currentScope()
        return repository.findByKey(tenantId, spaceId, key)
    }

    override fun getValue(key: String, default: String?): String? =
        getByKey(key)?.configValue ?: default

    override fun getBoolean(key: String, default: Boolean): Boolean =
        getByKey(key)?.configValue?.trim()?.lowercase()?.let {
            it == "true" || it == "1" || it == "yes" || it == "on"
        } ?: default

    override fun getInt(key: String, default: Int): Int =
        getByKey(key)?.configValue?.trim()?.toIntOrNull() ?: default

    override fun listByCategory(category: String): List<SystemConfigEntity> {
        val (tenantId, spaceId) = currentScope()
        return repository.listByCategory(tenantId, spaceId, category)
    }

    override fun pageByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<SystemConfigEntity> {
        val (tenantId, spaceId) = currentScope()
        return repository.pageConfigsByFilter(tenantId, spaceId, extraCondition, orderBy, pageNum, pageSize)
    }

    /**
     * 计算当前作用域：
     * - 系统租户上下文 → 操作全局系统配置（tenantId=0, spaceId=0）
     * - 租户上下文 → 受当前 tenantId/spaceId 隔离
     */
    private fun currentScope(): Pair<Long, Long> {
        return if (RequestContext.isSystemTenant()) {
            0L to 0L
        } else {
            val tenantId = RequestContext.getTenantId() ?: 0L
            val spaceId = RequestContext.getSpaceId() ?: 0L
            tenantId to spaceId
        }
    }
}
