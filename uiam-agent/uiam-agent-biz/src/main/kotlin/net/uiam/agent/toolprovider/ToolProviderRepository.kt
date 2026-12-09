package net.uiam.agent.toolprovider

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.SortField
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AgentToolProviders
import net.uiam.db.tables.AgentTools
import net.uiam.db.tables.AuthnApplications
import net.uiam.db.tables.IdentityIdentitySources
import net.uiam.db.tables.TenantSpaces
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * `agent_tool_providers` 数据访问层（UTIS v1 Task 5）。
 *
 * 全部行查询强制显式 `tenant_id` 谓词（`agent_tool_providers` 是
 * `TENANT_SCOPED` 表；租户内部 id 由服务层传入，不依赖 RequestContext 自报），
 * 再叠加 [andTenantIdIfScoped] 作为第二道防线。
 *
 * 三个批量 uuid 解析器（application/space/identity_source）供 Resp 装配杜绝 N+1
 * （照 `IdentitySourceRespAssembler` 的 IN 查询模式）。
 *
 * @author UIAM Team
 */
@Repository
open class ToolProviderRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = AgentToolProviders.AGENT_TOOL_PROVIDERS
    private val tools = AgentTools.AGENT_TOOLS

    fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findByUuid(tenantId: Long, uuid: String): ToolProviderRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.UUID.eq(uuid))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::map)

    open fun findByCode(tenantId: Long, code: String): ToolProviderRecord? =
        dsl.select(*t.fields())
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.CODE.eq(code))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(::map)

    /**
     * 分页查询：租户基线 + 软删过滤之上叠加调用方组装的 [extra] 条件
     * （q 关键词 / providerType 等）；排序字段 + `id` 锚点保证分页稳定。
     */
    open fun pageByFilter(
        tenantId: Long,
        extra: Condition?,
        orderBy: SortField<*>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ToolProviderRecord> {
        val condition = if (extra == null) baseCondition(tenantId) else baseCondition(tenantId).and(extra)
        return dsl.pageSelect(
            t,
            condition,
            listOf(orderBy, t.ID.desc()),
            pageNum,
            pageSize,
            ::map,
            *t.fields()
        )
    }

    open fun insert(record: ToolProviderRecord) {
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, record.id)
            .set(t.UUID, record.uuid)
            .set(t.TENANT_ID, record.tenantId)
            .set(t.SPACE_ID, record.spaceId)
            .set(t.CODE, record.code)
            .set(t.DISPLAY_NAME, record.displayName)
            .set(t.PROVIDER_TYPE, record.providerType)
            .set(t.RESOURCE_INDICATOR, record.resourceIndicator)
            .set(t.MCP_ENDPOINT, record.mcpEndpoint)
            .set(t.REST_BASE_URL, record.restBaseUrl)
            .set(t.PEP_APPLICATION_ID, record.pepApplicationId)
            .set(t.IDENTITY_SOURCE_ID, record.identitySourceId)
            .set(t.ALLOWED_CLIENT_TRUST_LEVELS, record.allowedClientTrustLevels)
            .set(t.ALLOWED_SCOPES, record.allowedScopes)
            .set(t.REQUIRE_DPOP, if (record.requireDpop) 1.toShort() else 0.toShort())
            .set(t.MANIFEST_SCHEMA_VERSION, record.manifestSchemaVersion)
            .set(t.MANIFEST_HASH, record.manifestHash)
            .set(t.LAST_SYNCED_AT, record.lastSyncedAt?.toLocalDateTime())
            .set(t.STATUS, record.status.toShort())
            .set(t.CREATED_BY, record.createdBy)
            .set(t.UPDATED_BY, record.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
    }

    /** 只写可变列——code/provider_type/resource_indicator/pep_application_id 等身份列创建后不变。 */
    open fun update(record: ToolProviderRecord) {
        // fail-closed：未挂租户的行不更新（正常链路恒有 tenant_id）
        val tenantId = record.tenantId ?: return
        dsl.update(t)
            .set(t.DISPLAY_NAME, record.displayName)
            .set(t.MCP_ENDPOINT, record.mcpEndpoint)
            .set(t.REST_BASE_URL, record.restBaseUrl)
            .set(t.ALLOWED_CLIENT_TRUST_LEVELS, record.allowedClientTrustLevels)
            .set(t.ALLOWED_SCOPES, record.allowedScopes)
            .set(t.REQUIRE_DPOP, if (record.requireDpop) 1.toShort() else 0.toShort())
            .set(t.MANIFEST_SCHEMA_VERSION, record.manifestSchemaVersion)
            .set(t.MANIFEST_HASH, record.manifestHash)
            .set(t.LAST_SYNCED_AT, record.lastSyncedAt?.toLocalDateTime())
            .set(t.STATUS, record.status.toShort())
            .set(t.UPDATED_BY, record.updatedBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(
                t.ID.eq(record.id)
                    .and(t.TENANT_ID.eq(tenantId))
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    /** 软删 + 停用（status → 0）；tenant_id 谓词强制，防止跨租户误删。 */
    open fun markDeleted(tenantId: Long, uuid: String) {
        val now = LocalDateTime.now()
        dsl.update(t)
            .set(t.DELETED_AT, now)
            .set(t.UPDATED_AT, now)
            .set(t.STATUS, 0.toShort())
            .where(t.TENANT_ID.eq(tenantId), t.UUID.eq(uuid), t.DELETED_AT.isNull)
            .execute()
    }

    /** 归属提供方的启用工具数（清单同步/发现面消费；tenant 谓词强制）。 */
    open fun countEnabledTools(tenantId: Long, providerId: Long): Long =
        dsl.fetchCount(
            dsl.selectOne().from(tools)
                .where(
                    tools.TENANT_ID.eq(tenantId),
                    tools.PROVIDER_ID.eq(providerId),
                    tools.STATUS.eq(1.toShort()),
                    tools.DELETED_AT.isNull
                )
        ).toLong()

    /** 批量版 [countEnabledTools]（Resp 列表装配用，GROUP BY 一次取整页）。 */
    open fun countEnabledToolsByProviderIds(tenantId: Long, providerIds: Set<Long>): Map<Long, Long> {
        if (providerIds.isEmpty()) return emptyMap()
        return dsl.select(tools.PROVIDER_ID, DSL.count(tools.ID))
            .from(tools)
            .where(
                tools.TENANT_ID.eq(tenantId),
                tools.PROVIDER_ID.`in`(providerIds),
                tools.STATUS.eq(1.toShort()),
                tools.DELETED_AT.isNull
            )
            .groupBy(tools.PROVIDER_ID)
            .fetch { r -> r.value1() to (r.value2()?.toLong() ?: 0L) }
            .toMap()
    }

    /** 启用中的提供方全集（运行面 resource_indicator 动态合并消费，Task 6）。 */
    open fun findEnabledResourceIndicators(tenantId: Long): List<ToolProviderRecord> =
        dsl.select(*t.fields())
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.STATUS.eq(1.toShort()))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .orderBy(t.CREATED_AT.desc(), t.ID.desc())
            .fetch(::map)

    // ================================ 发现目录运行面（Task 7） ================================

    /** 发现目录单行：启用提供方 + 其启用工具数（零工具提供方为 0）。 */
    data class EnabledProviderToolCount(
        val provider: ToolProviderRecord,
        val toolCount: Long,
    )

    /**
     * 运行面发现目录（`GET /v1/tool-providers/discover`，UTIS v1 Task 7）：
     * `status=1` 且未软删的提供方 + 各自启用工具数（tenant 谓词强制）。
     *
     * 计划指定的方法名沿用 `pageEnabledWithToolCount`，但 wire 契约
     * （`ToolProviderDiscoverResp`）钉死为无分页信封的裸列表，故一次性返回全量。
     * 实现为「启用提供方行 + [countEnabledToolsByProviderIds] 批量计数」两步——
     * 避免 JOIN + GROUP BY 全列在 MySQL/PG 上的功能依赖差异（可移植优先）。
     */
    open fun pageEnabledWithToolCount(tenantId: Long): List<EnabledProviderToolCount> {
        val providers = dsl.select(*t.fields())
            .from(t)
            .where(
                t.TENANT_ID.eq(tenantId)
                    .and(t.STATUS.eq(1.toShort()))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .orderBy(t.CODE.asc(), t.ID.asc())
            .fetch(::map)
        if (providers.isEmpty()) return emptyList()
        val toolCounts = countEnabledToolsByProviderIds(tenantId, providers.mapNotNull { it.id }.toSet())
        return providers.map { provider ->
            EnabledProviderToolCount(provider, provider.id?.let { toolCounts[it] } ?: 0L)
        }
    }

    // ================================ PDP 代查守卫（UTIS v1 Task 8） ================================

    /**
     * 按 `(tenant_id, name)` 解析工具归属提供方 code
     * （`agent_tools.provider_id → agent_tool_providers.code`；tenant 谓词强制）。
     *
     * 不含 status 过滤——工具归属「停用但仍注册」的提供方时也返回 code，
     * 供守卫区分「未归属提供方」（null，跳过检查）与「归属停用提供方」
     * （非 null，配合 [findEnabledProviderCodeByToolName] 判 DENY）。
     */
    open fun findProviderCodeByToolName(tenantId: Long, toolName: String): String? {
        if (toolName.isBlank()) return null
        return dsl.select(t.CODE)
            .from(tools)
            .join(t).on(tools.PROVIDER_ID.eq(t.ID))
            .where(
                tools.TENANT_ID.eq(tenantId)
                    .and(tools.NAME.eq(toolName))
                    .and(tools.DELETED_AT.isNull)
                    .and(t.TENANT_ID.eq(tenantId))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(t.CODE)
    }

    /**
     * [findProviderCodeByToolName] 的启用版（Ruling A）：仅提供方行
     * `status=1` 且未软删时返回 code，否则 null——停用提供方的工具不得被
     * 其 PEP 凭据代查，也不得视作「未注册」走 POLICY_FALLBACK 放行。
     */
    open fun findEnabledProviderCodeByToolName(tenantId: Long, toolName: String): String? {
        if (toolName.isBlank()) return null
        return dsl.select(t.CODE)
            .from(tools)
            .join(t).on(tools.PROVIDER_ID.eq(t.ID))
            .where(
                tools.TENANT_ID.eq(tenantId)
                    .and(tools.NAME.eq(toolName))
                    .and(tools.DELETED_AT.isNull)
                    .and(t.TENANT_ID.eq(tenantId))
                    .and(t.STATUS.eq(1.toShort()))
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .limit(1)
            .fetchOne(t.CODE)
    }

    /**
     * 工具默认义务（Task 10 PDP ALLOW 归并）：按 `(tenant_id, name)` 读
     * `agent_tools.default_obligations`（manifest 同步写入的 JSON text 列）。
     *
     * 防御解析（[parseDefaultObligations]）：列缺失 / 空白 / 畸形 JSON 一律视为
     * 「无默认义务」返回 null，绝不让清单脏数据打断 PDP 决策。
     */
    open fun findToolDefaultObligations(tenantId: Long, toolName: String): Map<String, Any?>? {
        if (toolName.isBlank()) return null
        val raw = dsl.select(tools.DEFAULT_OBLIGATIONS)
            .from(tools)
            .where(
                tools.TENANT_ID.eq(tenantId),
                tools.NAME.eq(toolName),
                tools.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(tools.DEFAULT_OBLIGATIONS)
        return parseDefaultObligations(raw)
    }

    // ================================ 清单同步运行面（Task 6） ================================

    /** 清单申报内工具的 `agent_tools` 行投影（含 UTIS v1 扩列；幂等 upsert/stale 的操作单元）。 */
    open class ManagedToolRow(
        var id: Long? = null,
        var uuid: String? = null,
        var tenantId: Long? = null,
        var spaceId: Long? = null,
        var name: String? = null,
        var displayName: String? = null,
        var description: String? = null,
        var inputSchema: String? = null,
        var handlerType: String? = null,
        var requiredPermission: String? = null,
        var providerId: Long? = null,
        var localName: String? = null,
        var outboundProviderCode: String? = null,
        var category: String? = null,
        var riskLevel: String? = null,
        var dataClassification: String? = null,
        var defaultObligations: String? = null,
        var syncStatus: String? = null,
        var status: Int? = null,
        var createdBy: Long? = null,
        var updatedBy: Long? = null,
    )

    /** 清单 `space_code` → 租户内 space 内部 id（tenant 谓词强制；未命中返回 null）。 */
    open fun resolveSpaceIdByCode(tenantId: Long, code: String): Long? {
        if (code.isBlank()) return null
        val s = TenantSpaces.TENANT_SPACES
        return dsl.select(s.ID)
            .from(s)
            .where(
                s.TENANT_ID.eq(tenantId),
                s.CODE.eq(code),
                s.DELETED_AT.isNull,
                s.STATUS.eq(1.toShort()),
            )
            .limit(1)
            .fetchOne(s.ID)
    }

    /** 按 `(tenant_id, name)` 查工具行（清单 upsert 键；tenant 谓词强制）。 */
    open fun findManagedToolByName(tenantId: Long, name: String): ManagedToolRow? {
        if (name.isBlank()) return null
        return dsl.select(*tools.fields())
            .from(tools)
            .where(
                tools.TENANT_ID.eq(tenantId),
                tools.NAME.eq(name),
                tools.DELETED_AT.isNull,
            )
            .limit(1)
            .fetchOne(::mapManagedTool)
    }

    /** 归属提供方的全部托管工具行（stale 标记输入；含停用行，tenant 谓词强制）。 */
    open fun findManagedToolsByProviderId(tenantId: Long, providerId: Long): List<ManagedToolRow> =
        dsl.select(*tools.fields())
            .from(tools)
            .where(
                tools.TENANT_ID.eq(tenantId),
                tools.PROVIDER_ID.eq(providerId),
                tools.DELETED_AT.isNull,
            )
            .orderBy(tools.NAME.asc())
            .fetch(::mapManagedTool)

    /** 分页查询归属指定工具提供方的托管工具（管理面展开视图；containsIgnoreCase 双库可移植）。 */
    open fun pageManagedToolsByProviderId(
        tenantId: Long,
        providerId: Long,
        q: String? = null,
        category: String? = null,
        syncStatus: String? = null,
        pageNum: Long,
        pageSize: Long,
    ): PageResult<ManagedToolRow> {
        var condition: Condition = tools.TENANT_ID.eq(tenantId)
            .and(tools.PROVIDER_ID.eq(providerId))
            .and(tools.DELETED_AT.isNull)
        q?.trim()?.takeIf { it.isNotEmpty() }?.let { kw ->
            condition = condition.and(
                tools.NAME.containsIgnoreCase(kw)
                    .or(tools.LOCAL_NAME.containsIgnoreCase(kw))
                    .or(tools.DISPLAY_NAME.containsIgnoreCase(kw)),
            )
        }
        category?.trim()?.takeIf { it.isNotEmpty() }?.let { cat ->
            condition = condition.and(tools.CATEGORY.eq(cat))
        }
        syncStatus?.trim()?.takeIf { it.isNotEmpty() }?.let { sync ->
            condition = condition.and(tools.SYNC_STATUS.eq(sync))
        }
        return dsl.pageSelect(
            tools,
            condition,
            listOf(tools.NAME.asc(), tools.ID.asc()),
            pageNum,
            pageSize,
            ::mapManagedTool,
            *tools.fields(),
        )
    }

    /** 清单新增工具插入（`handler_type=EXTERNAL_PEP`、`sync_status='active'`、status=1）。 */
    open fun insertManagedTool(row: ManagedToolRow) {
        val now = LocalDateTime.now()
        dsl.insertInto(tools)
            .set(tools.ID, row.id)
            .set(tools.UUID, row.uuid)
            .set(tools.TENANT_ID, row.tenantId)
            .set(tools.SPACE_ID, row.spaceId)
            .set(tools.NAME, row.name)
            .set(tools.DISPLAY_NAME, row.displayName)
            .set(tools.DESCRIPTION, row.description)
            .set(tools.INPUT_SCHEMA, row.inputSchema)
            .set(tools.HANDLER_TYPE, row.handlerType)
            .set(tools.REQUIRED_PERMISSION, row.requiredPermission)
            .set(tools.PROVIDER_ID, row.providerId)
            .set(tools.LOCAL_NAME, row.localName)
            .set(tools.OUTBOUND_PROVIDER_CODE, row.outboundProviderCode)
            .set(tools.CATEGORY, row.category)
            .set(tools.RISK_LEVEL, row.riskLevel ?: "read")
            .set(tools.DATA_CLASSIFICATION, row.dataClassification)
            .set(tools.DEFAULT_OBLIGATIONS, row.defaultObligations)
            .set(tools.SYNC_STATUS, row.syncStatus ?: "active")
            .set(tools.STATUS, (row.status ?: 1).toShort())
            .set(tools.CREATED_BY, row.createdBy)
            .set(tools.UPDATED_BY, row.updatedBy)
            .set(tools.CREATED_AT, now)
            .set(tools.UPDATED_AT, now)
            .execute()
    }

    /**
     * 清单元数据列更新（display_name/description/input_schema/required_permission/
     * local_name/outbound_provider_code/category/risk_level/data_classification/
     * default_obligations/sync_status/provider_id/updated_*）。
     *
     * 契约：**绝不写 status / deleted_at**（清单同步不得启停工具）；
     * `risk_level` 由服务层按「只严不宽」合并后再传。
     */
    open fun updateManagedToolMetadata(row: ManagedToolRow) {
        // fail-closed：未挂租户的行不更新（正常链路恒有 tenant_id）
        val tenantId = row.tenantId ?: return
        dsl.update(tools)
            .set(tools.DISPLAY_NAME, row.displayName)
            .set(tools.DESCRIPTION, row.description)
            .set(tools.INPUT_SCHEMA, row.inputSchema)
            .set(tools.REQUIRED_PERMISSION, row.requiredPermission)
            .set(tools.PROVIDER_ID, row.providerId)
            .set(tools.LOCAL_NAME, row.localName)
            .set(tools.OUTBOUND_PROVIDER_CODE, row.outboundProviderCode)
            .set(tools.CATEGORY, row.category)
            .set(tools.RISK_LEVEL, row.riskLevel)
            .set(tools.DATA_CLASSIFICATION, row.dataClassification)
            .set(tools.DEFAULT_OBLIGATIONS, row.defaultObligations)
            .set(tools.SYNC_STATUS, row.syncStatus)
            .set(tools.UPDATED_BY, row.updatedBy)
            .set(tools.UPDATED_AT, LocalDateTime.now())
            .where(
                tools.ID.eq(row.id),
                tools.TENANT_ID.eq(tenantId),
                tools.DELETED_AT.isNull,
            )
            .execute()
    }

    /** 清单中消失的托管工具置 `sync_status='stale'`（单列写，status/deleted_at 不动）。 */
    open fun markToolStale(tenantId: Long, toolId: Long, updatedBy: Long?) {
        dsl.update(tools)
            .set(tools.SYNC_STATUS, "stale")
            .set(tools.UPDATED_BY, updatedBy)
            .set(tools.UPDATED_AT, LocalDateTime.now())
            .where(
                tools.ID.eq(toolId),
                tools.TENANT_ID.eq(tenantId),
                tools.DELETED_AT.isNull,
            )
            .execute()
    }

    /**
     * 清单同步回写提供方行（display_name/provider_type/mcp_endpoint/rest_base_url/
     * manifest_schema_version/manifest_hash/last_synced_at/updated_*）。
     * 管理面 [update] 不写 provider_type；本方法按清单申报写。
     */
    open fun updateManifestSyncState(record: ToolProviderRecord) {
        // fail-closed：未挂租户的行不更新（正常链路恒有 tenant_id）
        val tenantId = record.tenantId ?: return
        dsl.update(t)
            .set(t.DISPLAY_NAME, record.displayName)
            .set(t.PROVIDER_TYPE, record.providerType)
            .set(t.MCP_ENDPOINT, record.mcpEndpoint)
            .set(t.REST_BASE_URL, record.restBaseUrl)
            .set(t.MANIFEST_SCHEMA_VERSION, record.manifestSchemaVersion)
            .set(t.MANIFEST_HASH, record.manifestHash)
            .set(t.LAST_SYNCED_AT, record.lastSyncedAt?.toLocalDateTime())
            .set(t.UPDATED_BY, record.updatedBy)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(
                t.ID.eq(record.id),
                t.TENANT_ID.eq(tenantId),
                t.DELETED_AT.isNull,
            )
            .execute()
    }

    private fun mapManagedTool(record: Record): ManagedToolRow = ManagedToolRow(
        id = record.get(tools.ID),
        uuid = record.get(tools.UUID),
        tenantId = record.get(tools.TENANT_ID),
        spaceId = record.get(tools.SPACE_ID),
        name = record.get(tools.NAME),
        displayName = record.get(tools.DISPLAY_NAME),
        description = record.get(tools.DESCRIPTION),
        inputSchema = record.get(tools.INPUT_SCHEMA),
        handlerType = record.get(tools.HANDLER_TYPE),
        requiredPermission = record.get(tools.REQUIRED_PERMISSION),
        providerId = record.get(tools.PROVIDER_ID),
        localName = record.get(tools.LOCAL_NAME),
        outboundProviderCode = record.get(tools.OUTBOUND_PROVIDER_CODE),
        category = record.get(tools.CATEGORY),
        riskLevel = record.get(tools.RISK_LEVEL),
        dataClassification = record.get(tools.DATA_CLASSIFICATION),
        defaultObligations = record.get(tools.DEFAULT_OBLIGATIONS),
        syncStatus = record.get(tools.SYNC_STATUS),
        status = record.get(tools.STATUS)?.toInt(),
        createdBy = record.get(tools.CREATED_BY),
        updatedBy = record.get(tools.UPDATED_BY),
    )

    // ========== Resp 装配批量解析（IN 查询，杜绝 N+1） ==========

    /** authn_applications 批量解析（内部 id → uuid）。 */
    open fun resolveApplicationUuidsByIds(ids: Set<Long>): Map<Long, String> {
        if (ids.isEmpty()) return emptyMap()
        val a = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(a.ID, a.UUID)
            .from(a)
            .where(a.ID.`in`(ids).andTenantIdIfScoped(a))
            .fetch { r -> r.get(a.ID) to r.get(a.UUID) }
            .toMap()
    }

    /** tenant_spaces 批量解析（内部 id → uuid）。 */
    open fun resolveSpaceUuidsByIds(ids: Set<Long>): Map<Long, String> {
        if (ids.isEmpty()) return emptyMap()
        val s = TenantSpaces.TENANT_SPACES
        return dsl.select(s.ID, s.UUID)
            .from(s)
            .where(s.ID.`in`(ids).andTenantIdIfScoped(s))
            .fetch { r -> r.get(s.ID) to r.get(s.UUID) }
            .toMap()
    }

    /** identity_identity_sources 批量解析（内部 id → uuid）。 */
    open fun resolveIdentitySourceUuidsByIds(ids: Set<Long>): Map<Long, String> {
        if (ids.isEmpty()) return emptyMap()
        val i = IdentityIdentitySources.IDENTITY_IDENTITY_SOURCES
        return dsl.select(i.ID, i.UUID)
            .from(i)
            .where(i.ID.`in`(ids).andTenantIdIfScoped(i))
            .fetch { r -> r.get(i.ID) to r.get(i.UUID) }
            .toMap()
    }

    /** 身份源 uuid → 内部 id（创建时解析归属；租户谓词强制）。 */
    open fun resolveIdentitySourceIdByUuid(tenantId: Long, uuid: String): Long? {
        if (uuid.isBlank()) return null
        val i = IdentityIdentitySources.IDENTITY_IDENTITY_SOURCES
        return dsl.select(i.ID)
            .from(i)
            .where(i.TENANT_ID.eq(tenantId), i.UUID.eq(uuid), i.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(i.ID)
    }

    private fun baseCondition(tenantId: Long): Condition =
        t.TENANT_ID.eq(tenantId)
            .and(t.DELETED_AT.isNull)
            .andTenantIdIfScoped(t)

    open fun map(record: Record): ToolProviderRecord = ToolProviderRecord(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        spaceId = record.get(t.SPACE_ID),
        code = record.get(t.CODE),
        displayName = record.get(t.DISPLAY_NAME),
        providerType = record.get(t.PROVIDER_TYPE),
        resourceIndicator = record.get(t.RESOURCE_INDICATOR),
        mcpEndpoint = record.get(t.MCP_ENDPOINT),
        restBaseUrl = record.get(t.REST_BASE_URL),
        pepApplicationId = record.get(t.PEP_APPLICATION_ID),
        identitySourceId = record.get(t.IDENTITY_SOURCE_ID),
        allowedClientTrustLevels = record.get(t.ALLOWED_CLIENT_TRUST_LEVELS),
        allowedScopes = record.get(t.ALLOWED_SCOPES),
        requireDpop = (record.get(t.REQUIRE_DPOP) ?: 0.toShort()) == 1.toShort(),
        manifestSchemaVersion = record.get(t.MANIFEST_SCHEMA_VERSION),
        manifestHash = record.get(t.MANIFEST_HASH),
        lastSyncedAt = record.get(t.LAST_SYNCED_AT)?.atOffset(ZoneOffset.UTC),
        status = (record.get(t.STATUS) ?: 1.toShort()).toInt(),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT)?.atOffset(ZoneOffset.UTC),
        updatedAt = record.get(t.UPDATED_AT)?.atOffset(ZoneOffset.UTC)
    )

    companion object {
        /**
         * `default_obligations` JSON 防御解析（Task 10）：非空白 JSON object →
         * `Map<String, Any?>`；null / 空白 / 非 object（如裸数组）/ 畸形 JSON → null
         * （= 无默认义务）。清单由外部提供方推送，绝不让脏数据打断 PDP 决策。
         */
        fun parseDefaultObligations(raw: String?): Map<String, Any?>? {
            val text = raw?.trim()?.takeIf { it.isNotBlank() } ?: return null
            val parsed = runCatching { JacksonUtils.parseMap(text) }.getOrNull() ?: return null
            return parsed.takeIf { it.isNotEmpty() }
        }
    }
}
