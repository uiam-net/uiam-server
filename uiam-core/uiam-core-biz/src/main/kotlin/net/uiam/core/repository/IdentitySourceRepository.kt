package net.uiam.core.repository

import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import net.uiam.db.tables.IdentityIdentitySources
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

@Repository
open class IdentitySourceRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = IdentityIdentitySources.IDENTITY_IDENTITY_SOURCES
    private val table = t
    private val allFields = t.fields()

    open fun findById(id: Long): IdentitySourceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .limit(1)
            .fetchOne(::map)
    }

    open fun findByUuid(uuid: String): IdentitySourceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .limit(1)
            .fetchOne(::map)
    }

    /** 串行化同一身份源的目录变更与主权切换，调用方须处于事务中。 */
    open fun lockForProvisioning(id: Long, tenantId: Long): IdentitySourceEntity? =
        dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).and(t.TENANT_ID.eq(tenantId)).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .forUpdate()
            .fetchOne(::map)

    open fun findByCode(tenantId: Long, code: String): IdentitySourceEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TENANT_ID.eq(tenantId).and(t.CODE.eq(code)).and(t.DELETED_AT.isNull))
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 身份源列表（统一查询标准入口）。
     *
     * 基线谓词（tenant + 软删）在仓储层强制追加，[extraCondition] 是
     * IdentitySourceRsqlFilterAdapter 编译产物（filter/q），二者 AND——租户边界不可被
     * 查询语言覆盖。排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageIdentitySourcesByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<IdentitySourceEntity> {
        var condition: Condition = t.DELETED_AT.isNull.and(t.TENANT_ID.eq(tenantId))
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    open fun insert(entity: IdentitySourceEntity): Int {
        prepareForInsert(entity)
        return dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.NAME, entity.name)
            .set(t.CODE, entity.code)
            .set(t.TYPE, entity.type)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CONFIG, entity.config)
            .set(t.SYNC_ENABLED, entity.syncEnabled)
            .set(t.LAST_SYNCED_AT, toLocalDateTime(entity.lastSyncedAt))
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.SOVEREIGNTY_MODE, entity.sovereigntyMode.code)
            .set(t.PASS_THROUGH_AUTH_ENABLED, entity.passThroughAuthEnabled)
            .set(t.WRITEBACK_ENABLED, entity.writebackEnabled)
            .set(t.SIDECAR_APPLICATION_ID, entity.sidecarApplicationId)
            .set(t.SIDECAR_SECRET_SUFFIX, entity.sidecarSecretSuffix)
            .set(t.SYNC_CURSORS, entity.syncCursors)
            .set(t.TUNNEL_STATUS, entity.tunnelStatus.code)
            .set(t.LAST_HEARTBEAT_AT, toLocalDateTime(entity.lastHeartbeatAt))
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: IdentitySourceEntity): Int {
        return dsl.update(table)
            .set(t.NAME, entity.name)
            .set(t.CODE, entity.code)
            .set(t.TYPE, entity.type)
            .set(t.STATUS, entity.status.toShort())
            .set(t.CONFIG, entity.config)
            .set(t.SYNC_ENABLED, entity.syncEnabled)
            .set(t.LAST_SYNCED_AT, toLocalDateTime(entity.lastSyncedAt))
            .set(t.SPACE_ID, entity.spaceId)
            .set(t.SOVEREIGNTY_MODE, entity.sovereigntyMode.code)
            .set(t.PASS_THROUGH_AUTH_ENABLED, entity.passThroughAuthEnabled)
            .set(t.WRITEBACK_ENABLED, entity.writebackEnabled)
            .set(t.SIDECAR_APPLICATION_ID, entity.sidecarApplicationId)
            .set(t.SIDECAR_SECRET_SUFFIX, entity.sidecarSecretSuffix)
            .set(t.SYNC_CURSORS, entity.syncCursors)
            .set(t.TUNNEL_STATUS, entity.tunnelStatus.code)
            .set(t.LAST_HEARTBEAT_AT, toLocalDateTime(entity.lastHeartbeatAt))
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    /**
     * 桥接开关定点更新（legacy ERP sidecar bridge）：仅写显式传入（非 null）的字段。
     *
     * @param id 身份源内部 id
     * @param sovereigntyMode 主权模式（null = 不变）
     * @param passThroughAuthEnabled 透传认证开关（null = 不变）
     * @param writebackEnabled 回写开关（null = 不变）
     */
    open fun updateBridgeFlags(
        id: Long,
        sovereigntyMode: SovereigntyMode? = null,
        passThroughAuthEnabled: Boolean? = null,
        writebackEnabled: Boolean? = null,
    ): Int {
        if (sovereigntyMode == null && passThroughAuthEnabled == null && writebackEnabled == null) return 0
        // 以 UPDATED_AT 播种拿到 UpdateSetMoreStep，条件字段按需追加
        var step = dsl.update(table).set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
        sovereigntyMode?.let { step = step.set(t.SOVEREIGNTY_MODE, it.code) }
        passThroughAuthEnabled?.let { step = step.set(t.PASS_THROUGH_AUTH_ENABLED, it) }
        writebackEnabled?.let { step = step.set(t.WRITEBACK_ENABLED, it) }
        return step
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    /**
     * Sidecar M2M 凭据定点更新（secret 明文不落库，只留后 4 位核对尾巴）。
     */
    open fun updateSidecarCredential(id: Long, applicationId: Long, secretSuffix: String?): Int {
        return dsl.update(table)
            .set(t.SIDECAR_APPLICATION_ID, applicationId)
            .set(t.SIDECAR_SECRET_SUFFIX, secretSuffix)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    /**
     * 隧道状态定点更新（心跳/对账器回写）。
     */
    open fun updateTunnelStatus(id: Long, status: BridgeTunnelStatus, heartbeatAt: OffsetDateTime?): Int {
        return dsl.update(table)
            .set(t.TUNNEL_STATUS, status.code)
            .set(t.LAST_HEARTBEAT_AT, toLocalDateTime(heartbeatAt))
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    /**
     * 同步水位线定点更新（管线批量落库后回写游标与最近同步时间）。
     */
    open fun updateSyncState(id: Long, syncCursors: String?, lastSyncedAt: OffsetDateTime): Int {
        return dsl.update(table)
            .set(t.SYNC_CURSORS, syncCursors)
            .set(t.LAST_SYNCED_AT, toLocalDateTime(lastSyncedAt))
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    /**
     * 隧道在线的 sidecar 身份源（状态对账器的基线：基线内不在线的会话将被置 offline）。
     */
    open fun listOnlineSidecarSources(): List<IdentitySourceEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TYPE.eq(SOURCE_TYPE_SIDECAR)
                    .and(t.STATUS.eq(1.toShort()))
                    .and(t.TUNNEL_STATUS.eq(BridgeTunnelStatus.ONLINE.code))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
    }

    /**
     * 回写目标身份源：erp_sidecar 类型、启用、回写开关打开且主权不在源端（hybrid/uiam_master）。
     */
    open fun listWritebackTargets(tenantId: Long): List<IdentitySourceEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.TYPE.eq(SOURCE_TYPE_SIDECAR))
                    .and(t.STATUS.eq(1.toShort()))
                    .and(t.WRITEBACK_ENABLED.eq(true))
                    .and(t.SOVEREIGNTY_MODE.ne(SovereigntyMode.ERP_MASTER.code))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .fetch(::map)
    }

    open fun softDelete(id: Long, deletedBy: Long?): Int {
        return dsl.update(table)
            .set(t.DELETED_AT, toLocalDateTime(OffsetDateTime.now()))
            .set(t.DELETED_BY, deletedBy)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.eq(id).andTenantIdIfScoped(t).and(t.DELETED_AT.isNull))
            .execute()
    }

    // ========== private ==========

    private fun prepareForInsert(entity: IdentitySourceEntity) {
        val now = OffsetDateTime.now()
        if (entity.id == null) entity.id = snowflakeIdGenerator.nextId()
        if (entity.uuid.isNullOrBlank()) entity.uuid = UuidUtils.generateV7()
        if (entity.createdAt == null) entity.createdAt = now
        if (entity.updatedAt == null) entity.updatedAt = now
    }

    private fun map(record: Record): IdentitySourceEntity {
        return IdentitySourceEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            name = record.get(t.NAME),
            code = record.get(t.CODE),
            type = record.get(t.TYPE),
            status = record.get(t.STATUS)?.toInt() ?: 1,
            config = record.get(t.CONFIG),
            syncEnabled = record.get(t.SYNC_ENABLED) ?: false,
            lastSyncedAt = record.get(t.LAST_SYNCED_AT)?.let(::toOffsetDateTime),
            spaceId = record.get(t.SPACE_ID),
            sovereigntyMode = SovereigntyMode.fromWire(record.get(t.SOVEREIGNTY_MODE)) ?: SovereigntyMode.ERP_MASTER,
            passThroughAuthEnabled = record.get(t.PASS_THROUGH_AUTH_ENABLED) ?: false,
            writebackEnabled = record.get(t.WRITEBACK_ENABLED) ?: false,
            sidecarApplicationId = record.get(t.SIDECAR_APPLICATION_ID),
            sidecarSecretSuffix = record.get(t.SIDECAR_SECRET_SUFFIX),
            syncCursors = record.get(t.SYNC_CURSORS),
            tunnelStatus = BridgeTunnelStatus.fromWire(record.get(t.TUNNEL_STATUS)) ?: BridgeTunnelStatus.OFFLINE,
            lastHeartbeatAt = record.get(t.LAST_HEARTBEAT_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            deletedBy = record.get(t.DELETED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }

    companion object {
        /** Sidecar 桥接身份源类型值（identity_identity_sources.type）。 */
        const val SOURCE_TYPE_SIDECAR = "erp_sidecar"
        const val SOURCE_TYPE_SCIM = "scim"

        fun hasBoundProvisioningClient(type: String?): Boolean =
            type == SOURCE_TYPE_SIDECAR || type == SOURCE_TYPE_SCIM
    }
}
