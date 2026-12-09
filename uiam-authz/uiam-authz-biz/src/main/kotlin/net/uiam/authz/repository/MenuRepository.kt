package net.uiam.authz.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.springframework.stereotype.Repository
import net.uiam.authz.domain.entity.MenuEntity
import net.uiam.core.repository.andTenantIdIfScoped
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import net.uiam.db.tables.AuthzMenus
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 菜单数据访问层
 *
 * 提供菜单的 CRUD 数据访问操作。
 */
@Repository
open class MenuRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    // 生成的类型安全表/字段（替代手写 DSL.field(DSL.name(...))）
    private val t = AuthzMenus.AUTHZ_MENUS
    private val table = t
    private val allFields = t.fields()

    // Instance-level convenience accessors（保留外部消费者使用的 getter，委托给生成字段）
    val idField get() = t.ID
    val uuidField get() = t.UUID
    val tenantIdField get() = t.TENANT_ID
    val codeField get() = t.CODE
    val typeField get() = t.TYPE
    val labelField get() = t.LABEL
    val labelEnField get() = t.LABEL_EN
    val iconField get() = t.ICON
    val routerField get() = t.ROUTER
    val stateField get() = t.STATE
    val sortOrderField get() = t.SORT_ORDER
    val parentIdField get() = t.PARENT_ID
    val ruleField get() = t.RULE
    val isVisibleField get() = t.IS_VISIBLE
    val deletedAtField get() = t.DELETED_AT
    val createdByField get() = t.CREATED_BY
    val createdAtField get() = t.CREATED_AT
    val updatedByField get() = t.UPDATED_BY
    val updatedAtField get() = t.UPDATED_AT

    open fun selectByCondition(baseCondition: Condition): List<MenuEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(baseCondition)
            .orderBy(t.SORT_ORDER.asc())
            .fetch(::mapRecord)
    }

    /**
     * 分页查询菜单（count + limit/offset + PageResult 装配统一由 pageSelect 处理）。
     */
    open fun page(whereCondition: Condition, pageNum: Long, pageSize: Long): PageResult<MenuEntity> {
        return dsl.pageSelect(table, whereCondition, t.SORT_ORDER.asc(), pageNum, pageSize, ::mapRecord, *allFields)
    }

    /**
     * 菜单列表（统一查询标准入口，/sysv1/menus）。
     *
     * 基线谓词（软删）在仓储层强制追加，[extraCondition] 是 MenuRsqlFilterAdapter
     * 编译产物（filter/q），二者 AND——菜单为全局表，无租户维度。
     * 排序经 [SortField] 白名单映射传入，默认由调用方传 DEFAULT_SORT。
     */
    open fun pageMenusByFilter(
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<MenuEntity> {
        var condition: Condition = activeCondition()
        extraCondition?.let { condition = condition.and(it) }
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::mapRecord, *allFields)
    }

    open fun countChildren(parentInternalId: Long, baseCondition: Condition): Int {
        return dsl.fetchCount(
            dsl.selectOne()
                .from(table)
                .where(t.PARENT_ID.eq(parentInternalId))
                .and(baseCondition)
        )
    }

    open fun getByInternalId(id: Long): MenuEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(::mapRecord)
    }

    open fun getByUuid(uuid: String, baseCondition: Condition): MenuEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(uuid))
            .and(baseCondition)
            .limit(1)
            .fetchOne(::mapRecord)
    }

    open fun insert(menu: MenuEntity): Int {
        val now = OffsetDateTime.now()
        if (menu.id == null) {
            menu.id = snowflakeIdGenerator.nextId()
        }
        if (menu.uuid.isNullOrBlank()) {
            menu.uuid = UuidUtils.generateV7()
        }
        if (menu.createdAt == null) {
            menu.createdAt = now
        }
        menu.updatedAt = now

        return dsl.insertInto(table)
            .set(t.ID, menu.id)
            .set(t.UUID, menu.uuid)
            .set(t.TENANT_ID, menu.tenantId)
            .set(t.CODE, menu.code)
            .set(t.TYPE, menu.type)
            .set(t.LABEL, menu.label)
            .set(t.LABEL_EN, menu.labelEn)
            .set(t.ICON, menu.icon)
            .set(t.ROUTER, menu.router)
            .set(t.STATE, menu.state)
            .set(t.SORT_ORDER, menu.sortOrder)
            .set(t.PARENT_ID, menu.parentId)
            .set(t.RULE, menu.rule)
            .set(t.IS_VISIBLE, menu.isVisible)
            .set(t.CREATED_BY, menu.createdBy)
            .set(t.CREATED_AT, toLocalDateTime(menu.createdAt))
            .set(t.UPDATED_BY, menu.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(menu.updatedAt))
            .execute()
    }

    open fun updateById(internalId: Long, menu: MenuEntity): Int {
        return dsl.update(table)
            .set(t.TENANT_ID, menu.tenantId)
            .set(t.CODE, menu.code)
            .set(t.TYPE, menu.type)
            .set(t.LABEL, menu.label)
            .set(t.LABEL_EN, menu.labelEn)
            .set(t.ICON, menu.icon)
            .set(t.ROUTER, menu.router)
            .set(t.STATE, menu.state)
            .set(t.SORT_ORDER, menu.sortOrder)
            .set(t.PARENT_ID, menu.parentId)
            .set(t.RULE, menu.rule)
            .set(t.IS_VISIBLE, menu.isVisible)
            .set(t.UPDATED_BY, menu.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(menu.updatedAt))
            .where(t.ID.eq(internalId).andTenantIdIfScoped(t))
            .execute()
    }

    open fun deleteById(internalId: Long): Int {
        return dsl.deleteFrom(table)
            .where(t.ID.eq(internalId).andTenantIdIfScoped(t))
            .execute()
    }

    open fun updateState(internalIds: List<Long>, state: Int): Int {
        if (internalIds.isEmpty()) {
            return 0
        }
        return dsl.update(table)
            .set(t.STATE, state)
            .set(t.UPDATED_AT, toLocalDateTime(OffsetDateTime.now()))
            .where(t.ID.`in`(internalIds).andTenantIdIfScoped(t))
            .and(activeCondition())
            .execute()
    }

    open fun selectDistinctRules(baseCondition: Condition): List<String> {
        return dsl.selectDistinct(t.RULE)
            .from(table)
            .where(t.RULE.isNotNull)
            .and(baseCondition)
            .orderBy(t.RULE.asc())
            .fetch(t.RULE)
            .filterNotNull()
    }

    fun activeCondition(): Condition = t.DELETED_AT.isNull()

    open fun mapRecord(record: Record): MenuEntity {
        return MenuEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            code = record.get(t.CODE),
            type = record.get(t.TYPE),
            label = record.get(t.LABEL),
            labelEn = record.get(t.LABEL_EN),
            icon = record.get(t.ICON),
            router = record.get(t.ROUTER),
            state = record.get(t.STATE),
            sortOrder = record.get(t.SORT_ORDER),
            parentId = record.get(t.PARENT_ID),
            rule = record.get(t.RULE),
            isVisible = record.get(t.IS_VISIBLE),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime),
            createdBy = record.get(t.CREATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedBy = record.get(t.UPDATED_BY),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime)
        )
    }

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
