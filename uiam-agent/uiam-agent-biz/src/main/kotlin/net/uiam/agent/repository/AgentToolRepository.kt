package net.uiam.agent.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.agent.domain.entity.AgentToolEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentTools
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * MCP 工具数据访问层
 *
 * 基于 jOOQ 的 agent_tools 表 CRUD，所有查询自动追加租户谓词（[andTenantIdIfScoped]）。
 *
 * @author UIAM Team
 * @since 2026-07-17
 */
@Repository
open class AgentToolRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AgentTools.AGENT_TOOLS
    private val table = t
    private val allFields = t.fields()

    /**
     * 生成下一个 Snowflake ID（供 service 层 insert 时使用）
     */
    fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findById(id: Long): AgentToolEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    open fun findByUuid(uuid: String): AgentToolEntity? {
        if (uuid.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按租户 + 工具名查询（MCP tools/call 解析用）。
     *
     * 显式传入 tenantId，避免依赖 RequestContext（MCP 调用链可能不在标准租户过滤器内）。
     */
    open fun findByTenantAndName(tenantId: Long, name: String): AgentToolEntity? {
        if (name.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.NAME.eq(name),
                t.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 列出租户下所有启用的工具（含 tenant_id=0 的系统内置工具）。
     *
     * 用于 MCP tools/list —— 调用方再做 required_permission 过滤。
     */
    open fun listActiveByTenant(tenantId: Long): List<AgentToolEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.DELETED_AT.isNull,
                t.STATUS.eq(1.toShort()),
                // 当前租户私有工具 + 全局共享工具（tenant_id = 0）
                t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L))
            )
            .orderBy(t.CREATED_AT.desc())
            .fetch(::map)
    }

    /**
     * 描述缺失的工具（AI 描述生成目标集，permission-explain P2）：
     * 当前租户私有（**不含** tenant_id=0 系统内置——租户不应由 AI 改写全局工具）、
     * 未删、description 为空；按 name 排序取前 limit 条。
     */
    open fun findMissingDescriptions(tenantId: Long, limit: Int): List<AgentToolEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.DELETED_AT.isNull,
                t.DESCRIPTION.isNull.or(t.DESCRIPTION.eq(""))
            )
            .orderBy(t.NAME.asc())
            .limit(limit.coerceIn(1, 200))
            .fetch(::map)
    }

    open fun insert(entity: AgentToolEntity) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.INPUT_SCHEMA, entity.inputSchema)
            .set(t.HANDLER_TYPE, entity.handlerType)
            .set(t.HANDLER_CONFIG, entity.handlerConfig)
            .set(t.REQUIRED_PERMISSION, entity.requiredPermission)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: AgentToolEntity) {
        dsl.update(table)
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.NAME, entity.name)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.INPUT_SCHEMA, entity.inputSchema)
            .set(t.HANDLER_TYPE, entity.handlerType)
            .set(t.HANDLER_CONFIG, entity.handlerConfig)
            .set(t.REQUIRED_PERMISSION, entity.requiredPermission)
            .set(t.STATUS, entity.status?.toShort())
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 软删除
     */
    open fun softDelete(id: Long, deletedBy: Long?) {
        val now = LocalDateTime.now()
        dsl.update(table)
            .set(t.DELETED_AT, now)
            .set(t.UPDATED_AT, now)
            .set(t.UPDATED_BY, deletedBy)
            .set(t.STATUS, 0.toShort())
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 分页查询（统一查询标准）。
     *
     * 基线谓词只在仓储层：软删（deleted_at is null）+ 租户基线（当前租户私有 + tenant_id=0
     * 的全局共享工具；[tenantId] 为 null 时沿用旧语义不加租户谓词）；
     * [extraCondition] 来自 [net.uiam.agent.search.AgentToolRsqlFilterAdapter]。
     */
    open fun pageByFilter(
        tenantId: Long?,
        extraCondition: Condition?,
        orderBy: List<org.jooq.SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentToolEntity> {
        val conditions = mutableListOf<Condition>(t.DELETED_AT.isNull)
        if (tenantId != null) {
            // 当前租户私有工具 + 全局共享工具（tenant_id = 0）
            conditions += t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L))
        }
        extraCondition?.let { conditions += it }
        val condition = conditions.fold(DSL.trueCondition(), Condition::and)
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    open fun map(record: Record): AgentToolEntity {
        return AgentToolEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID),
            name = record.get(t.NAME),
            displayName = record.get(t.DISPLAY_NAME),
            description = record.get(t.DESCRIPTION),
            inputSchema = record.get(t.INPUT_SCHEMA),
            handlerType = record.get(t.HANDLER_TYPE) ?: "INTERNAL_BEAN",
            handlerConfig = record.get(t.HANDLER_CONFIG),
            requiredPermission = record.get(t.REQUIRED_PERMISSION),
            status = record.get(t.STATUS)?.toInt(),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
