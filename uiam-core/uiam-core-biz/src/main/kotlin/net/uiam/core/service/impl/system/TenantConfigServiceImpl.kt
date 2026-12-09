package net.uiam.core.service.impl.system

import org.springframework.stereotype.Service
import org.jooq.Condition
import org.jooq.SortField
import net.uiam.core.domain.entity.TenantConfigEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.map
import net.uiam.core.domain.resp.TenantConfigResp
import net.uiam.core.repository.TenantConfigRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.system.ITenantConfigService
import java.time.OffsetDateTime

@Service
class TenantConfigServiceImpl(
    private val tenantConfigRepository: TenantConfigRepository,
    private val tenantBaseService: ITenantBaseService
) : ITenantConfigService {

    override fun getString(tenantId: Long, key: String): String? {
        return getEntity(tenantId, key)?.value
    }

    override fun getString(tenantId: Long, key: String, defaultValue: String): String {
        return getString(tenantId, key) ?: defaultValue
    }

    override fun getNumber(tenantId: Long, key: String): Number? {
        return getEntity(tenantId, key)?.value?.toDoubleOrNull()
    }

    override fun getBoolean(tenantId: Long, key: String): Boolean {
        return getEntity(tenantId, key)?.value?.toBoolean() ?: false
    }

    override fun getJson(tenantId: Long, key: String): String? {
        val entity = tenantConfigRepository.findTenantConfig(tenantId, key)
        return if (entity?.dataType.equals("json", ignoreCase = true)) entity?.configValue else null
    }

    override fun set(
        tenantId: Long,
        key: String,
        value: Any,
        dataType: String,
        operatorId: String?
    ): TenantConfigResp {
        return set(tenantId, key, value, null, dataType, operatorId)
    }

    override fun set(
        tenantId: Long,
        key: String,
        value: Any,
        description: String?,
        dataType: String,
        operatorId: String?
    ): TenantConfigResp {
        val existing = tenantConfigRepository.findTenantConfig(tenantId, key)
        val valueStr = value.toString()
        val operatorInternalId = operatorId?.toLongOrNull()

        return if (existing != null) {
            existing.configValue = valueStr
            existing.dataType = dataType
            existing.description = description
            existing.updatedAt = OffsetDateTime.now()
            existing.updatedBy = operatorInternalId
            tenantConfigRepository.updateTenantConfig(existing)
            toResp(existing)
        } else {
            val entity = TenantConfigEntity(
                tenantId = tenantId,
                configKey = key,
                configValue = valueStr,
                dataType = dataType,
                description = description,
                isPublic = false,
                isEncrypted = false,
                isReadonly = false,
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now(),
                createdBy = operatorInternalId,
                updatedBy = operatorInternalId
            )
            tenantConfigRepository.insertTenantConfig(entity)
            toResp(entity)
        }
    }

    override fun delete(tenantId: Long, key: String, operatorId: String?) {
        tenantConfigRepository.deleteTenantConfig(tenantId, key)
    }

    override fun getAll(tenantId: Long): Map<String, Any> {
        return tenantConfigRepository.listTenantConfigs(tenantId)
            .associate { it.configKey!! to (it.configValue ?: "") }
    }

    override fun getByGroup(tenantId: Long, group: String): Map<String, Any> {
        return tenantConfigRepository.listTenantConfigs(tenantId, group = group)
            .associate { it.configKey!! to (it.configValue ?: "") }
    }

    /**
     * 租户配置列表（统一查询标准入口）。
     *
     * 目标租户由 controller 的 legacy `tenantId` 参数（系统管理员语义）决定；
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 为适配器编译产物。
     */
    fun pageListByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<TenantConfigResp> {
        return tenantConfigRepository.pageTenantConfigsByFilter(tenantId, extraCondition, orderBy, pageNum, pageSize)
            .let { PageResult.of(it.data.map(::toResp), it.pagination.total, it.pagination.page, it.pagination.size) }
    }

    override fun refreshCache(tenantId: Long, key: String?) {
    }

    override fun setBatch(
        tenantId: Long,
        configs: Map<String, Any>,
        operatorId: String?
    ) {
        configs.forEach { (key, value) ->
            set(tenantId, key, value, "string", operatorId)
        }
    }

    override fun exists(tenantId: Long, key: String): Boolean {
        return tenantConfigRepository.findTenantConfig(tenantId, key) != null
    }

    override fun getEntity(tenantId: Long, key: String): TenantConfigResp? {
        return tenantConfigRepository.findTenantConfig(tenantId, key)?.let(::toResp)
    }

    override fun getPublicConfigs(tenantId: Long): List<TenantConfigResp> {
        return tenantConfigRepository.listTenantConfigs(tenantId, publicOnly = true).map(::toResp)
    }

    private fun toResp(entity: TenantConfigEntity): TenantConfigResp {
        return TenantConfigResp(
            id = requireUuid(entity),
            internalId = entity.id,
            tenantId = resolveTenantUuid(entity.tenantId),
            internalTenantId = entity.tenantId,
            key = entity.configKey,
            value = entity.configValue,
            dataType = entity.dataType,
            isPublic = entity.isPublic,
            configGroup = entity.configGroup,
            description = entity.description,
            createdAt = entity.createdAt?.toLocalDateTime(),
            updatedAt = entity.updatedAt?.toLocalDateTime()
        )
    }

    private fun requireUuid(entity: TenantConfigEntity): String {
        return entity.uuid ?: throw IllegalStateException("TenantConfig UUID 为空: ${entity.id ?: "unknown"}")
    }

    private fun resolveTenantUuid(tenantId: Long?): String? {
        return tenantId?.let { tenantBaseService.getById(it)?.id }
    }
}
