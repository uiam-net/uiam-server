package net.uiam.authn.repository

import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.domain.entity.AppTemplateEntity
import net.uiam.db.tables.UiamAppTemplates
import java.time.ZoneOffset

/**
 * 应用模板仓储（uiam_app_templates）
 *
 * 模板目录是全局共享数据（表无 tenant_id 列），不做租户隔离过滤——
 * 所有租户读取同一份目录，租户差异体现在实例化产物（authn_applications）上。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
@Repository
open class AppTemplateRepository(
    private val dsl: DSLContext
) {

    private val tplT = UiamAppTemplates.UIAM_APP_TEMPLATES
    private val tplTable = tplT
    private val tplAllFields = tplT.fields()

    /**
     * 全部模板（管理端目录列表入口），含停用占位模板（标 enabled=false，
     * 供管理端目录页整体渲染），按 sort_order 升序、code 兜底稳定排序。
     */
    open fun findAll(): List<AppTemplateEntity> {
        return dsl.select(*tplAllFields)
            .from(tplTable)
            .orderBy(tplT.SORT_ORDER.asc(), tplT.CODE.asc())
            .fetch(::mapTemplate)
    }

    /**
     * 按自然键查模板（instantiate/verify 的解析入口）。
     * 不带 enabled 过滤——启用状态守卫是服务层业务规则（停用模板报"模板已停用"而非"不存在"）。
     */
    open fun findByCode(code: String): AppTemplateEntity? {
        return dsl.select(*tplAllFields)
            .from(tplTable)
            .where(tplT.CODE.eq(code))
            .limit(1)
            .fetchOne(::mapTemplate)
    }

    private fun mapTemplate(record: Record): AppTemplateEntity {
        return AppTemplateEntity(
            code = record.get(tplT.CODE),
            name = record.get(tplT.NAME),
            category = record.get(tplT.CATEGORY),
            protocol = record.get(tplT.PROTOCOL) ?: "OIDC",
            iconUrl = record.get(tplT.ICON_URL),
            docsUrl = record.get(tplT.DOCS_URL),
            configSchema = record.get(tplT.CONFIG_SCHEMA),
            defaultPaths = record.get(tplT.DEFAULT_PATHS),
            sortOrder = record.get(tplT.SORT_ORDER) ?: 0,
            enabled = record.get(tplT.ENABLED) ?: true,
            createdAt = record.get(tplT.CREATED_AT)?.let { it.atOffset(ZoneOffset.UTC) },
            updatedAt = record.get(tplT.UPDATED_AT)?.let { it.atOffset(ZoneOffset.UTC) }
        )
    }
}
