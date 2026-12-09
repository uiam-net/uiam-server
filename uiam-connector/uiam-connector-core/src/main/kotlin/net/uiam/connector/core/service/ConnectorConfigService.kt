package net.uiam.connector.core.service

import net.uiam.connector.core.api.ConnectorConfig
import net.uiam.connector.core.api.ConnectorProvider
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.registry.ConnectorRegistry
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import org.jooq.DSLContext
import org.jooq.Condition
import org.jooq.Record
import org.jooq.SortField
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.db.tables.ConnectorConfigs
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * Connector 配置管理服务
 *
 * 负责 Connector 配置的 CRUD 操作和配置解析。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Service
open class ConnectorConfigService(
    private val dsl: DSLContext,
    private val registry: ConnectorRegistry,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val logger = LoggerFactory.getLogger(ConnectorConfigService::class.java)
    private val t = ConnectorConfigs.CONNECTOR_CONFIGS
    private val table = t
    private val allFields = t.fields()

    /**
     * 列出空间内已启用的 Connector 配置
     *
     * @param spaceId 空间 id
     * @param type 可选的 connector 类型过滤（不区分大小写，例如 "wecom" / "github"）
     */
    open fun listEnabled(spaceId: Long, type: String? = null): List<ConnectorConfigEntity> {
        var condition = t.SPACE_ID.eq(spaceId).and(t.ENABLED.eq(true))
        if (!type.isNullOrBlank()) {
            condition = condition.and(t.CONNECTOR_TYPE.equalIgnoreCase(type.trim()))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(condition)
            .fetch(::mapRecord)
    }

    /**
     * 分页列出空间内所有 Connector 配置（统一查询标准）
     *
     * 基线谓词只在仓储层：space_id 来自路径参数解析；
     * [extraCondition] 来自 [net.uiam.connector.core.search.ConnectorConfigRsqlFilterAdapter]。
     */
    open fun listPageByFilter(
        spaceId: Long,
        extraCondition: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ConnectorConfigEntity> {
        var condition: Condition = t.SPACE_ID.eq(spaceId)
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapRecord, *allFields)
    }

    /**
     * 列出空间内所有 Connector 配置（不分页）
     */
    open fun listAll(spaceId: Long): List<ConnectorConfigEntity> =
        dsl.select(*allFields)
            .from(table)
            .where(t.SPACE_ID.eq(spaceId))
            .fetch(::mapRecord)

    /**
     * 获取指定类型的 Connector 配置
     */
    open fun getConfig(spaceId: Long, type: String): ConnectorConfigEntity? =
        dsl.select(*allFields)
            .from(table)
            .where(t.SPACE_ID.eq(spaceId))
            .and(t.CONNECTOR_TYPE.eq(type))
            .limit(1)
            .fetchOne(::mapRecord)

    /**
     * 获取已启用的 Connector 配置和对应的 Provider，不存在或未启用则抛出异常
     */
    open fun getEnabledConfigOrThrow(spaceId: Long, type: String): Pair<ConnectorConfigEntity, ConnectorProvider> {
        val entity = getConfig(spaceId, type)
            ?: throwError(ErrorCodeEnum.CONNECTOR_NOT_FOUND, "Connector not found: $type")

        if (!entity.enabled) {
            throwError(ErrorCodeEnum.CONNECTOR_NOT_ENABLED, "Connector not enabled: $type")
        }

        val provider = registry.getProvider(type)
            ?: throwError(ErrorCodeEnum.CONNECTOR_NOT_FOUND, "Provider not registered: $type")

        return entity to provider
    }

    /**
     * 解析 Connector 配置 JSON 为具体的配置对象
     */
    open fun parseConfig(entity: ConnectorConfigEntity, provider: ConnectorProvider): ConnectorConfig {
        val json = entity.config
            ?: throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "Config is empty")
        return JacksonUtils.parseObject(json, provider.configClass)
            ?: throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "Failed to parse config")
    }

    /**
     * 校验配置 JSON 是否可被对应 Provider 解析
     *
     * 通过 Jackson 反序列化验证：格式错误或字段缺失会抛出异常。
     * 启用（enabled=true）时必须提供有效配置。
     */
    open fun validateConfig(type: String, configJson: String?) {
        val provider = registry.getProvider(type)
        if (provider == null) {
            logger.warn("No provider registered for type: $type, skipping config validation")
            return
        }
        if (configJson.isNullOrBlank()) {
            throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "配置不能为空")
        }
        try {
            JacksonUtils.parseObject(configJson, provider.configClass)
                ?: throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "配置解析失败")
        } catch (e: ProblemException) {
            throw e
        } catch (e: Exception) {
            throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "配置格式错误: ${e.message}")
        }
    }

    /**
     * 创建或更新 Connector 配置
     *
     * @param tenantId 租户 ID（冗余存储，便于隔离查询）
     */
    open fun saveConfig(
        spaceId: Long, type: String, name: String?,
        configJson: String?, enabled: Boolean, userId: Long?,
        tenantId: Long? = null,
    ) {
        // 启用时必须校验配置
        if (enabled && configJson != null) {
            validateConfig(type, configJson)
        }

        val existing = getConfig(spaceId, type)
        if (existing != null) {
            val updatedAt = OffsetDateTime.now()
            existing.name = name ?: existing.name
            if (configJson != null) {
                existing.config = configJson
            }
            existing.enabled = enabled
            existing.updatedBy = userId
            existing.updatedAt = updatedAt
            if (tenantId != null) {
                existing.tenantId = tenantId
            }

            dsl.update(table)
                .set(t.TENANT_ID, existing.tenantId)
                .set(t.NAME, existing.name)
                .set(t.CONFIG, existing.config)
                .set(t.ENABLED, existing.enabled)
                .set(t.UPDATED_BY, existing.updatedBy)
                .set(t.UPDATED_AT, toLocalDateTime(updatedAt))
                .where(t.ID.eq(existing.id))
                .execute()
        } else {
            val now = OffsetDateTime.now()
            val entity = ConnectorConfigEntity(
                id = snowflakeIdGenerator.nextId(),
                uuid = UuidUtils.generateV7(),
                tenantId = tenantId,
                spaceId = spaceId,
                connectorType = type,
                name = name,
                config = configJson,
                enabled = enabled,
                createdBy = userId,
                updatedBy = userId,
                createdAt = now,
                updatedAt = now,
            )

            dsl.insertInto(table)
                .set(t.ID, entity.id)
                .set(t.UUID, entity.uuid)
                .set(t.TENANT_ID, entity.tenantId)
                .set(t.SPACE_ID, entity.spaceId)
                .set(t.CONNECTOR_TYPE, entity.connectorType)
                .set(t.NAME, entity.name)
                .set(t.CONFIG, entity.config)
                .set(t.ENABLED, entity.enabled)
                .set(t.CREATED_BY, entity.createdBy)
                .set(t.UPDATED_BY, entity.updatedBy)
                .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
                .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
                .execute()
        }
    }

    /**
     * 删除 Connector 配置
     */
    open fun deleteConfig(spaceId: Long, type: String) {
        dsl.deleteFrom(table)
            .where(t.SPACE_ID.eq(spaceId))
            .and(t.CONNECTOR_TYPE.eq(type))
            .execute()
    }

    private fun mapRecord(record: Record): ConnectorConfigEntity {
        return ConnectorConfigEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            connectorType = record.get(t.CONNECTOR_TYPE),
            name = record.get(t.NAME),
            config = record.get(t.CONFIG),
            enabled = record.get(t.ENABLED) ?: false,
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
        )
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): java.time.LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    private fun toOffsetDateTime(value: java.time.LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }
}
