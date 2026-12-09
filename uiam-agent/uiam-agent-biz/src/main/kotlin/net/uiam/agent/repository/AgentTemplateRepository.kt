package net.uiam.agent.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.agent.domain.entity.AgentTemplateEntity
import net.uiam.agent.domain.ref.AgentTemplateRef
import net.uiam.core.context.RequestContext
import net.uiam.core.context.runWithoutTenantFilter
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentTemplates
import net.uiam.db.tables.IdentityAgentIdentities
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * AI 服务定义（AgentTemplate）数据访问层
 *
 * 基于 jOOQ 的 agent_templates 表 CRUD，所有查询只返回未删除行；
 * 按 uuid 的查询为读路径，带「当前租户 + tenant_id=0 系统内置模板」哨兵基线
 * （[findByUuid]），更新/软删语句仍由 [andTenantIdIfScoped] 严格限定当前租户，
 * 分页查询的租户基线为「当前租户私有 + tenant_id=0 的系统内置模板」。
 *
 * 模板编码在 (tenant_id, code, version) 维度唯一（DB 约束
 * uk_agent_templates_tenant_code_version）；tenant_id=0 系统模板即全局唯一。
 * 软删除行仍占用唯一约束——修订走"新版本行"语义，不复活旧行。
 *
 * role_ids/scopes/boundary 保持原始 JSON 文本，解析在 service 层做
 * （与 authn_applications.allowed_scopes 的存储惯例一致）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
@Repository
open class AgentTemplateRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AgentTemplates.AGENT_TEMPLATES
    private val table = t
    private val allFields = t.fields()

    /**
     * 生成下一个 Snowflake ID（供 service 层 insert 时使用）
     */
    fun nextId(): Long = snowflakeIdGenerator.nextId()

    /**
     * 按 uuid 查询模板（读路径含系统内置模板）。
     *
     * 读查找带全局哨兵基线 `tenant_id = current OR tenant_id = 0`（与
     * [pageByFilter] 一致）：系统内置模板全租户可读、可实例化；写路径
     * （[update]/[softDelete]）仍用严格 [andTenantIdIfScoped] 限定当前租户，
     * 系统模板的变更在 service 层显式拒绝，防止哨兵范围的写造成静默 0 行更新。
     * 无租户上下文（RequestContext 无 tenantId）时沿用 [andTenantIdIfScoped]
     * 的组合语义：不加租户谓词。
     */
    /** 按内部主键查询模板（Agent Resp 组装与边界合并用）。 */
    open fun findById(id: Long): AgentTemplateEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    open fun findByUuid(uuid: String): AgentTemplateEntity? {
        if (uuid.isBlank()) {
            return null
        }
        val tenantId = RequestContext.getTenantId()
        val uuidCondition = if (tenantId != null) {
            t.UUID.eq(uuid).and(t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L)))
        } else {
            t.UUID.eq(uuid)
        }
        return dsl.select(*allFields)
            .from(table)
            .where(uuidCondition)
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按租户 + 编码查询模板（version 为 null 时取该编码的最新版本）。
     *
     * 显式传入 tenantId——tenant_id=0 的系统内置模板由调用方以 0 号租户读取，
     * 不依赖 RequestContext（实例化链路可能在标准租户过滤器外）。
     */
    open fun findByCode(tenantId: Long, code: String, version: String? = null): AgentTemplateEntity? {
        val conditions = mutableListOf<Condition>(
            t.TENANT_ID.eq(tenantId), t.CODE.eq(code), t.DELETED_AT.isNull
        )
        version?.let { conditions += t.VERSION.eq(it) }
        return dsl.select(*allFields).from(table)
            .where(conditions.fold(DSL.trueCondition(), Condition::and))
            // 最新版本按 id 降序取（Snowflake 严格单调于创建时间）；语义化版本字符串
            // 按字典序比较会误判 1.2.0 > 1.10.0
            .orderBy(t.ID.desc())
            .limit(1).fetchOne(::map)
    }

    open fun insert(entity: AgentTemplateEntity) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.CODE, entity.code)
            .set(t.NAME, entity.name)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.VERSION, entity.version)
            .set(t.ROLE_IDS, entity.roleIds)
            .set(t.SCOPES, entity.scopes)
            .set(t.BOUNDARY, entity.boundary)
            .set(t.ALLOW_DELEGATION, toShort(entity.allowDelegation))
            .set(t.MAX_TOKEN_TTL_SECONDS, entity.maxTokenTtlSeconds)
            .set(t.MAX_SESSION_TTL_SECONDS, entity.maxSessionTtlSeconds)
            .set(t.MAX_DELEGATION_DEPTH, entity.maxDelegationDepth?.toShort())
            .set(t.RISK_LEVEL, entity.riskLevel)
            .set(t.DEFAULT_AUTONOMY_LEVEL, entity.defaultAutonomyLevel ?: "L1_SUPERVISED")
            .set(t.STATUS, entity.status?.toShort())
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: AgentTemplateEntity) {
        dsl.update(table)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.ROLE_IDS, entity.roleIds)
            .set(t.SCOPES, entity.scopes)
            .set(t.BOUNDARY, entity.boundary)
            .set(t.ALLOW_DELEGATION, toShort(entity.allowDelegation))
            .set(t.MAX_TOKEN_TTL_SECONDS, entity.maxTokenTtlSeconds)
            .set(t.MAX_SESSION_TTL_SECONDS, entity.maxSessionTtlSeconds)
            .set(t.MAX_DELEGATION_DEPTH, entity.maxDelegationDepth?.toShort())
            .set(t.RISK_LEVEL, entity.riskLevel)
            .set(t.DEFAULT_AUTONOMY_LEVEL, entity.defaultAutonomyLevel ?: "L1_SUPERVISED")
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
     * 基线谓词只在仓储层：软删（deleted_at is null）+ 租户基线（当前租户私有 +
     * tenant_id=0 的全局共享系统模板；[tenantId] 为 null 时沿用旧语义不加租户谓词）；
     * [extra] 来自 RSQL filter adapter。
     */
    open fun pageByFilter(
        tenantId: Long?,
        extra: Condition?,
        orderBy: List<SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentTemplateEntity> {
        val conditions = mutableListOf<Condition>(t.DELETED_AT.isNull)
        if (tenantId != null) {
            // 当前租户私有模板 + 全局共享系统模板（tenant_id = 0）
            conditions += t.TENANT_ID.eq(tenantId).or(t.TENANT_ID.eq(0L))
        }
        extra?.let { conditions += it }
        val condition = conditions.fold(DSL.trueCondition(), Condition::and)
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    /**
     * 模板被引用数（软删拒绝的判据，spec 9.1 DELETE 语义）。
     *
     * 刻意跨租户统计，经 [runWithoutTenantFilter] 显式豁免租户检查：
     * tenant_id=0 的系统内置模板会被任意租户的 agent 引用，追加租户谓词会漏计；
     * 而租户私有模板只能被本租户 agent 引用（template_id 为全局唯一 Snowflake），
     * 无谓词计数同样正确——两种模板下无租户过滤的计数都是安全且正确的。
     */
    open fun countActiveReferences(templateId: Long): Int =
        runWithoutTenantFilter {
            dsl.fetchCount(
                dsl.selectOne().from(IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES)
                    .where(IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES.TEMPLATE_ID.eq(templateId))
                    .and(IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES.DELETED_AT.isNull)
            )
        }

    /**
     * 模板内部 id → 引用对象（uuid/code/name/version，Agent Resp 组装用）。
     *
     * 刻意不追加租户谓词：agent 登记行可引用 tenant_id=0 的系统内置模板，
     * 租户谓词会漏解析；template_id 为全局唯一 Snowflake 主键，无谓词按主键
     * 反查与 [countActiveReferences] 的跨租户基线同理，安全且正确。
     */
    open fun refById(id: Long): AgentTemplateRef? {
        return dsl.select(t.UUID, t.CODE, t.NAME, t.VERSION)
            .from(table)
            .where(t.ID.eq(id))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne { record ->
                AgentTemplateRef(
                    uuid = record.value1(),
                    code = record.value2(),
                    name = record.value3(),
                    version = record.value4()
                )
            }
    }

    open fun map(record: Record): AgentTemplateEntity {
        return AgentTemplateEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            code = record.get(t.CODE),
            name = record.get(t.NAME),
            displayName = record.get(t.DISPLAY_NAME),
            description = record.get(t.DESCRIPTION),
            version = record.get(t.VERSION),
            roleIds = record.get(t.ROLE_IDS),
            scopes = record.get(t.SCOPES),
            boundary = record.get(t.BOUNDARY),
            allowDelegation = record.get(t.ALLOW_DELEGATION) == 1.toShort(),
            maxTokenTtlSeconds = record.get(t.MAX_TOKEN_TTL_SECONDS),
            maxSessionTtlSeconds = record.get(t.MAX_SESSION_TTL_SECONDS),
            maxDelegationDepth = record.get(t.MAX_DELEGATION_DEPTH)?.toInt(),
            riskLevel = record.get(t.RISK_LEVEL),
            defaultAutonomyLevel = record.get(t.DEFAULT_AUTONOMY_LEVEL) ?: "L1_SUPERVISED",
            status = record.get(t.STATUS)?.toInt(),
            createdBy = record.get(t.CREATED_BY),
            updatedBy = record.get(t.UPDATED_BY),
            createdAt = record.get(t.CREATED_AT)?.let(::toOffsetDateTime),
            updatedAt = record.get(t.UPDATED_AT)?.let(::toOffsetDateTime),
            deletedAt = record.get(t.DELETED_AT)?.let(::toOffsetDateTime)
        )
    }

    /** smallint 布尔列（allow_delegation NOT NULL，默认 0）→ Boolean。 */
    private fun toShort(flag: Boolean?): Short = if (flag == true) 1.toShort() else 0.toShort()

    private fun toOffsetDateTime(value: LocalDateTime): OffsetDateTime {
        return value.atOffset(ZoneOffset.UTC)
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
