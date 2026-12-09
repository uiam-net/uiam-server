package net.uiam.agent.repository

import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Record
import org.jooq.impl.DSL
import org.springframework.stereotype.Repository
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.core.domain.ref.IdentityRef
import net.uiam.core.domain.ref.OrganizationRef
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnApplications
import net.uiam.db.tables.IdentityAgentIdentities
import net.uiam.db.tables.IdentityIdentities
import net.uiam.db.tables.IdentityMemberships
import net.uiam.db.tables.OrgMembershipRelations
import net.uiam.db.tables.OrgOrganizations
import net.uiam.db.tables.TenantSpaces
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.jooq.extension.pageSelect
import java.time.LocalDateTime
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 智能体身份码（AIC）登记数据访问层
 *
 * 基于 jOOQ 的 identity_agent_identities 表 CRUD，除
 * [findByAicAnyState]（复活语义需要看软删行）外所有查询只返回未删除行；
 * 查询自动追加租户谓词（[andTenantIdIfScoped]）。
 *
 * `aic` 的全局唯一由 DB 约束 `uk_agent_identities_aic` 硬保证——
 * 本仓储不做跨租户查询，跨租户撞码在 insert 时以唯一约束冲突暴露。
 *
 * @author UIAM Team
 * @since 2026-09-01
 */
@Repository
open class AgentIdentityRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) {

    private val t = IdentityAgentIdentities.IDENTITY_AGENT_IDENTITIES
    private val table = t
    private val allFields = t.fields()

    /**
     * 生成下一个 Snowflake ID（供 service 层 insert 时使用）
     */
    fun nextId(): Long = snowflakeIdGenerator.nextId()

    open fun findByUuid(uuid: String): AgentIdentityEntity? {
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

    open fun findById(id: Long): AgentIdentityEntity? {
        return dsl.select(*allFields)
            .from(table)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .and(t.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按租户 + AIC 查询未删除行。
     */
    open fun findByAic(tenantId: Long, aic: String): AgentIdentityEntity? {
        if (aic.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.AIC.eq(aic),
                t.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按租户 + AIC 查询任意状态行（含软删除），登记复活语义用。
     * 仍限定在本租户内——跨租户行不可见也不可复活。
     */
    open fun findByAicAnyState(tenantId: Long, aic: String): AgentIdentityEntity? {
        if (aic.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.AIC.eq(aic)
            )
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 按应用内部 id 查询未删除行（一个应用只登记一条 Agent 身份）。
     * 追加租户谓词（[andTenantIdIfScoped]）——与其他查询同基线，
     * 不依赖 application_id 的全局唯一性做隔离。
     */
    open fun findByApplicationId(applicationId: Long): AgentIdentityEntity? =
        dsl.select(*allFields).from(table)
            .where(t.APPLICATION_ID.eq(applicationId).andTenantIdIfScoped(t), t.DELETED_AT.isNull)
            .limit(1).fetchOne(::map)

    /**
     * 按租户 + 外部系统映射查询未删除行（Task 7 外部映射冲突检查用，
     * 对应 DB 约束 uk_agent_identities_external）。
     */
    open fun findByExternalMapping(
        tenantId: Long,
        externalAgentSystem: String,
        externalAgentId: String
    ): AgentIdentityEntity? {
        if (externalAgentSystem.isBlank() || externalAgentId.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.EXTERNAL_AGENT_SYSTEM.eq(externalAgentSystem),
                t.EXTERNAL_AGENT_ID.eq(externalAgentId),
                t.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(::map)
    }

    /** 按租户 + 托管 Broker 应用 ID + 外部 Agent 主键查询未删除行（Batch 2A）。 */
    open fun findByBrokerAndExternalId(
        tenantId: Long,
        brokerApplicationId: Long,
        externalAgentId: String
    ): AgentIdentityEntity? {
        if (externalAgentId.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.BROKER_APPLICATION_ID.eq(brokerApplicationId),
                t.EXTERNAL_AGENT_ID.eq(externalAgentId),
                t.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(::map)
    }

    /** 统计某 Broker 在指定租户下未退役的托管型数字员工数量（Batch 2A 配额上限防滥用）。 */
    open fun countActiveHostedByBroker(tenantId: Long, brokerApplicationId: Long): Long {
        return dsl.selectCount()
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.BROKER_APPLICATION_ID.eq(brokerApplicationId),
                t.HOSTING_MODE.eq(AgentIdentityEntity.HOSTING_PLATFORM_HOSTED),
                t.LIFECYCLE_STATUS.ne(AgentIdentityEntity.LIFECYCLE_RETIRED),
                t.DELETED_AT.isNull
            )
            .fetchOne(0, Long::class.java) ?: 0L
    }

    /** Broker 客户端元数据投影（供 BrokerAgentService 校验 agent_broker_policy）。 */
    data class BrokerApplicationRecord(
        val id: Long,
        val uuid: String,
        val clientId: String,
        val tenantId: Long,
        val customClientMetadata: String?
    )

    /** 按 client_id 查询未删除应用及其 custom_client_metadata（支持跨租户平台级 Broker）。 */
    open fun findBrokerApplicationByClientId(clientId: String): BrokerApplicationRecord? {
        if (clientId.isBlank()) return null
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.ID, app.UUID, app.CLIENT_ID, app.TENANT_ID, app.CUSTOM_CLIENT_METADATA)
            .from(app)
            .where(app.CLIENT_ID.eq(clientId))
            .and(app.DELETED_AT.isNull)
            .limit(1)
            .fetchOne { r ->
                BrokerApplicationRecord(
                    id = r[app.ID]!!,
                    uuid = r[app.UUID].orEmpty(),
                    clientId = r[app.CLIENT_ID].orEmpty(),
                    tenantId = r[app.TENANT_ID] ?: 0L,
                    customClientMetadata = r[app.CUSTOM_CLIENT_METADATA]
                )
            }
    }

    /** 查询租户下默认/首个有效 Space ID（Broker 登记未指定 spaceUuid 时回落）。 */
    open fun findDefaultSpaceId(tenantId: Long): Long? {
        val s = TenantSpaces.TENANT_SPACES
        return dsl.select(s.ID)
            .from(s)
            .where(s.TENANT_ID.eq(tenantId))
            .and(s.DELETED_AT.isNull)
            .and(s.STATUS.eq(1.toShort()))
            .orderBy(s.ID.asc())
            .limit(1)
            .fetchOne(s.ID)
    }

    /** 解析数字员工底层 AGENT membership_id（托管型优先读 membership_id，独立型回落 application_id 反查）。 */
    open fun resolveAgentMembershipId(agent: AgentIdentityEntity): Long? {
        return agent.membershipId
            ?: agent.applicationId?.let(::findServiceAccountMembershipIdByApplicationId)
    }

    /** 按 membership 内部 id 查 uuid（Resp 组装用）。 */
    open fun findMembershipUuidById(membershipId: Long): String? {
        val m = IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(m.UUID)
            .from(m)
            .where(m.ID.eq(membershipId))
            .and(m.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(m.UUID)
    }

    /**
     * 治理列写入：find 后经 mapper 修改，再走既有 update 全列更新（事务由调用方持有）。
     */
    open fun updateGovernance(id: Long, mapper: (AgentIdentityEntity) -> Unit): AgentIdentityEntity? {
        val entity = findById(id) ?: return null
        mapper(entity)
        update(entity)
        return entity
    }

    /**
     * 应用 uuid → 内部 id（校验登记的应用存在于当前租户）。
     */
    open fun applicationIdByUuid(applicationUuid: String): Long? {
        if (applicationUuid.isBlank()) {
            return null
        }
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.ID)
            .from(app)
            .where(app.UUID.eq(applicationUuid).andTenantIdIfScoped(app))
            .and(app.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /** 应用内部 id → uuid（Resp 组装用）。 */
    open fun applicationUuidById(id: Long): String? {
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.UUID)
            .from(app)
            .where(app.ID.eq(id).andTenantIdIfScoped(app))
            .limit(1)
            .fetchOne()?.value1()
    }

    /** 应用内部 id → OAuth client_id（幂等实例化返回既有 clientId 用）。 */
    open fun applicationClientIdById(id: Long): String? {
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.CLIENT_ID)
            .from(app)
            .where(app.ID.eq(id).andTenantIdIfScoped(app))
            .and(app.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /**
     * owner 团队组织 uuid → 内部 id（Agent 实例化归属解析用）。
     *
     * org_organizations 为 TENANT_SCOPED 表（TenantScopedTables 注册），owner 团队
     * 必须属于当前租户——租户谓词经 [andTenantIdIfScoped] 自动追加，无需显式豁免。
     */
    open fun ownerTeamIdByUuid(uuid: String): Long? {
        if (uuid.isBlank()) {
            return null
        }
        val org = OrgOrganizations.ORG_ORGANIZATIONS
        return dsl.select(org.ID)
            .from(org)
            .where(org.UUID.eq(uuid).andTenantIdIfScoped(org))
            .and(org.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /**
     * owner 用户身份 uuid → 内部 id（Agent 实例化归属解析用）。
     *
     * 优先按全局人员表 `identity_identities.uuid` 匹配；未命中时回退按当前租户
     * `identity_memberships.uuid` 反查其绑定的 `identity_id`（2A：兼容仅持有
     * membership_uuid 的外部平台如 外部编排器）。
     */
    open fun ownerUserIdByUuid(uuid: String): Long? {
        if (uuid.isBlank()) {
            return null
        }
        val identity = IdentityIdentities.IDENTITY_IDENTITIES
        val direct = dsl.select(identity.ID)
            .from(identity)
            .where(identity.UUID.eq(uuid))
            .and(identity.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
        if (direct != null) {
            return direct
        }
        val membership = IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(membership.IDENTITY_ID)
            .from(membership)
            .where(membership.UUID.eq(uuid).andTenantIdIfScoped(membership))
            .and(membership.IDENTITY_ID.isNotNull)
            .and(membership.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /** owner 团队组织内部 id → uuid（lifecycle 事件上下文用，与 [ownerTeamIdByUuid] 反向）。 */
    open fun ownerTeamUuidById(id: Long): String? {
        val org = OrgOrganizations.ORG_ORGANIZATIONS
        return dsl.select(org.UUID)
            .from(org)
            .where(org.ID.eq(id).andTenantIdIfScoped(org))
            .and(org.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /** owner 用户身份内部 id → uuid（lifecycle 事件上下文用，与 [ownerUserIdByUuid] 反向）。 */
    open fun ownerUserUuidById(id: Long): String? {
        val identity = IdentityIdentities.IDENTITY_IDENTITIES
        return dsl.select(identity.UUID)
            .from(identity)
            .where(identity.ID.eq(id))
            .and(identity.DELETED_AT.isNull)
            .limit(1)
            .fetchOne()?.value1()
    }

    /**
     * owner 团队组织内部 id → [OrganizationRef]（uuid + name，Agent Resp 组装用，
     * 与 [ownerTeamUuidById] 同基线：org_organizations 为租户私有表，租户谓词自动追加）。
     */
    open fun ownerTeamRefById(id: Long): OrganizationRef? {
        val org = OrgOrganizations.ORG_ORGANIZATIONS
        return dsl.select(org.UUID, org.NAME)
            .from(org)
            .where(org.ID.eq(id).andTenantIdIfScoped(org))
            .and(org.DELETED_AT.isNull)
            .limit(1)
            .fetchOne { record -> OrganizationRef(uuid = record.value1(), name = record.value2()) }
    }

    /**
     * owner 用户身份内部 id → [IdentityRef]（uuid + username，Agent Resp 组装用，
     * 与 [ownerUserUuidById] 同基线：identity_identities 为全局人员表，按主键反查）。
     *
     * identity_identities 无登录名列，人员标识取 NAME 列（全局人员表的最贴近
     * 人类可读标识）填入 [IdentityRef.username] 槽位。
     */
    open fun ownerUserRefById(id: Long): IdentityRef? {
        val identity = IdentityIdentities.IDENTITY_IDENTITIES
        return dsl.select(identity.UUID, identity.NAME)
            .from(identity)
            .where(identity.ID.eq(id))
            .and(identity.DELETED_AT.isNull)
            .limit(1)
            .fetchOne { record -> IdentityRef(uuid = record.value1(), username = record.value2()) }
    }

    /** 批量应用 id → uuid（分页 Resp 组装用，避免 N+1）。 */
    open fun applicationUuidsByIds(ids: Collection<Long>): Map<Long, String> {
        if (ids.isEmpty()) {
            return emptyMap()
        }
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.ID, app.UUID)
            .from(app)
            .where(app.ID.`in`(ids).andTenantIdIfScoped(app))
            .fetch { record -> record.value1() to record.value2() }
            .toMap()
    }

    open fun insert(entity: AgentIdentityEntity) {
        dsl.insertInto(table)
            .set(t.ID, entity.id)
            .set(t.UUID, entity.uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.SPACE_ID, entity.spaceId ?: 0L)
            .set(t.APPLICATION_ID, entity.applicationId)
            .set(t.HOSTING_MODE, entity.hostingMode ?: AgentIdentityEntity.HOSTING_STANDALONE_CLIENT)
            .set(t.BROKER_APPLICATION_ID, entity.brokerApplicationId)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.AIC, entity.aic)
            .set(t.AIC_TYPE, entity.aicType)
            .set(t.AIC_STATUS, entity.aicStatus)
            .set(t.ONTOLOGY_AIC, entity.ontologyAic)
            .set(t.AIC_ISSUER, entity.aicIssuer)
            .set(t.AIC_REGISTERED_AT, toLocalDateTime(entity.aicRegisteredAt))
            .set(t.AIC_REVOKED_AT, toLocalDateTime(entity.aicRevokedAt))
            .set(t.CAI_SERIAL, entity.caiSerial)
            .set(t.CAI_NOT_AFTER, toLocalDateTime(entity.caiNotAfter))
            .set(t.SOURCE, entity.source)
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TEMPLATE_ID, entity.templateId)
            .set(t.OWNER_TEAM_ID, entity.ownerTeamId)
            .set(t.OWNER_USER_ID, entity.ownerUserId)
            .set(t.LIFECYCLE_STATUS, entity.lifecycleStatus)
            .set(t.ALLOW_DELEGATION, toShortNullable(entity.allowDelegation))
            .set(t.MAX_DELEGATION_DEPTH, entity.maxDelegationDepth?.toShort())
            .set(t.LAST_REVIEWED_AT, toLocalDateTime(entity.lastReviewedAt))
            .set(t.EXTERNAL_AGENT_SYSTEM, entity.externalAgentSystem)
            .set(t.EXTERNAL_AGENT_ID, entity.externalAgentId)
            .set(t.AGENT_CODE, entity.agentCode)
            .set(t.AUTONOMY_LEVEL, entity.autonomyLevel ?: "L1_SUPERVISED")
            .set(t.BOUNDARY_OVERRIDE, entity.boundaryOverride)
            .set(t.MAX_TOKEN_TTL_OVERRIDE, entity.maxTokenTtlOverride)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, toLocalDateTime(entity.createdAt))
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            .execute()
    }

    open fun update(entity: AgentIdentityEntity) {
        dsl.update(table)
            .set(t.SPACE_ID, entity.spaceId ?: 0L)
            .set(t.APPLICATION_ID, entity.applicationId)
            .set(t.HOSTING_MODE, entity.hostingMode ?: AgentIdentityEntity.HOSTING_STANDALONE_CLIENT)
            .set(t.BROKER_APPLICATION_ID, entity.brokerApplicationId)
            .set(t.MEMBERSHIP_ID, entity.membershipId)
            .set(t.AIC_TYPE, entity.aicType)
            .set(t.AIC_STATUS, entity.aicStatus)
            .set(t.ONTOLOGY_AIC, entity.ontologyAic)
            .set(t.AIC_ISSUER, entity.aicIssuer)
            .set(t.AIC_REGISTERED_AT, toLocalDateTime(entity.aicRegisteredAt))
            .set(t.AIC_REVOKED_AT, toLocalDateTime(entity.aicRevokedAt))
            .set(t.CAI_SERIAL, entity.caiSerial)
            .set(t.CAI_NOT_AFTER, toLocalDateTime(entity.caiNotAfter))
            .set(t.DISPLAY_NAME, entity.displayName)
            .set(t.DESCRIPTION, entity.description)
            .set(t.TEMPLATE_ID, entity.templateId)
            .set(t.OWNER_TEAM_ID, entity.ownerTeamId)
            .set(t.OWNER_USER_ID, entity.ownerUserId)
            .set(t.LIFECYCLE_STATUS, entity.lifecycleStatus)
            .set(t.ALLOW_DELEGATION, toShortNullable(entity.allowDelegation))
            .set(t.MAX_DELEGATION_DEPTH, entity.maxDelegationDepth?.toShort())
            .set(t.LAST_REVIEWED_AT, toLocalDateTime(entity.lastReviewedAt))
            .set(t.EXTERNAL_AGENT_SYSTEM, entity.externalAgentSystem)
            .set(t.EXTERNAL_AGENT_ID, entity.externalAgentId)
            .set(t.AGENT_CODE, entity.agentCode)
            .set(t.AUTONOMY_LEVEL, entity.autonomyLevel ?: "L1_SUPERVISED")
            .set(t.BOUNDARY_OVERRIDE, entity.boundaryOverride)
            .set(t.MAX_TOKEN_TTL_OVERRIDE, entity.maxTokenTtlOverride)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.UPDATED_AT, toLocalDateTime(entity.updatedAt))
            // 复活语义需要把软删行拉回（DELETED_AT → null）；正常更新时本就为 null
            .set(t.DELETED_AT, toLocalDateTime(entity.deletedAt))
            .where(t.ID.eq(entity.id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 生命周期状态流转（suspend / resume / revoke 专用，不触碰其他列）。
     */
    open fun updateStatus(
        id: Long,
        status: String,
        revokedAt: OffsetDateTime?,
        updatedBy: Long?
    ) {
        val now = LocalDateTime.now()
        dsl.update(table)
            .set(t.AIC_STATUS, status)
            .set(t.AIC_REVOKED_AT, toLocalDateTime(revokedAt))
            .set(t.UPDATED_BY, updatedBy)
            .set(t.UPDATED_AT, now)
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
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
            .where(t.ID.eq(id).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 按租户 + 业务编码查询未删除行（agent_code 变更唯一性预检用，对应
     * DB 约束 uk_agent_identities_agent_code）。
     */
    open fun findByAgentCode(tenantId: Long, agentCode: String): AgentIdentityEntity? {
        if (agentCode.isBlank()) {
            return null
        }
        return dsl.select(*allFields)
            .from(table)
            .where(
                t.TENANT_ID.eq(tenantId),
                t.AGENT_CODE.eq(agentCode),
                t.DELETED_AT.isNull
            )
            .limit(1)
            .fetchOne(::map)
    }

    /**
     * 分页查询（统一查询标准）。
     *
     * 基线谓词只在仓储层：软删 + 当前租户（AIC 登记是租户私有数据，
     * 不存在 tenant_id=0 的全局共享行）；[extraCondition] 来自
     * [net.uiam.agent.search.AgentIdentityRsqlFilterAdapter]。
     */
    open fun pageByFilter(
        tenantId: Long,
        extraCondition: Condition?,
        orderBy: List<org.jooq.SortField<*>>,
        pageNum: Long,
        pageSize: Long
    ): PageResult<AgentIdentityEntity> {
        val conditions = mutableListOf<Condition>(
            t.DELETED_AT.isNull,
            t.TENANT_ID.eq(tenantId)
        )
        extraCondition?.let { conditions += it }
        val condition = conditions.fold(DSL.trueCondition(), Condition::and)
        return dsl.pageSelect(table, condition, orderBy, pageNum, pageSize, ::map, *allFields)
    }

    open fun map(record: Record): AgentIdentityEntity {
        return AgentIdentityEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantId = record.get(t.TENANT_ID),
            spaceId = record.get(t.SPACE_ID) ?: 0L,
            applicationId = record.get(t.APPLICATION_ID),
            hostingMode = record.get(t.HOSTING_MODE) ?: AgentIdentityEntity.HOSTING_STANDALONE_CLIENT,
            brokerApplicationId = record.get(t.BROKER_APPLICATION_ID),
            membershipId = record.get(t.MEMBERSHIP_ID),
            aic = record.get(t.AIC),
            aicType = record.get(t.AIC_TYPE) ?: AgentIdentityEntity.TYPE_ENTITY,
            aicStatus = record.get(t.AIC_STATUS) ?: AgentIdentityEntity.STATUS_REGISTERED,
            ontologyAic = record.get(t.ONTOLOGY_AIC),
            aicIssuer = record.get(t.AIC_ISSUER),
            aicRegisteredAt = record.get(t.AIC_REGISTERED_AT)?.let(::toOffsetDateTime),
            aicRevokedAt = record.get(t.AIC_REVOKED_AT)?.let(::toOffsetDateTime),
            caiSerial = record.get(t.CAI_SERIAL),
            caiNotAfter = record.get(t.CAI_NOT_AFTER)?.let(::toOffsetDateTime),
            source = record.get(t.SOURCE) ?: AgentIdentityEntity.SOURCE_MANUAL,
            displayName = record.get(t.DISPLAY_NAME),
            description = record.get(t.DESCRIPTION),
            templateId = record.get(t.TEMPLATE_ID),
            ownerTeamId = record.get(t.OWNER_TEAM_ID),
            ownerUserId = record.get(t.OWNER_USER_ID),
            lifecycleStatus = record.get(t.LIFECYCLE_STATUS) ?: AgentIdentityEntity.LIFECYCLE_ACTIVE,
            allowDelegation = record.get(t.ALLOW_DELEGATION)?.let { it == 1.toShort() },
            maxDelegationDepth = record.get(t.MAX_DELEGATION_DEPTH)?.toInt(),
            lastReviewedAt = record.get(t.LAST_REVIEWED_AT)?.let(::toOffsetDateTime),
            externalAgentSystem = record.get(t.EXTERNAL_AGENT_SYSTEM),
            externalAgentId = record.get(t.EXTERNAL_AGENT_ID),
            agentCode = record.get(t.AGENT_CODE),
            autonomyLevel = record.get(t.AUTONOMY_LEVEL) ?: "L1_SUPERVISED",
            boundaryOverride = record.get(t.BOUNDARY_OVERRIDE),
            maxTokenTtlOverride = record.get(t.MAX_TOKEN_TTL_OVERRIDE),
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

    /**
     * 解析当前租户下的有效 Space 内部 ID（支持 UUID 或内部 Long 字符串）。
     * 未命中、不属于当前租户或已禁用/删除返回 null。
     */
    open fun resolveSpaceId(tenantId: Long, spaceIdentifier: String): Long? {
        val trimmed = spaceIdentifier.trim()
        if (trimmed.isEmpty()) return null
        val s = TenantSpaces.TENANT_SPACES
        val idCandidate = trimmed.toLongOrNull()
        val matchCond = if (idCandidate != null) {
            s.UUID.eq(trimmed).or(s.ID.eq(idCandidate))
        } else {
            s.UUID.eq(trimmed)
        }
        return dsl.select(s.ID)
            .from(s)
            .where(s.TENANT_ID.eq(tenantId))
            .and(s.DELETED_AT.isNull)
            .and(s.STATUS.eq(1.toShort()))
            .and(matchCond)
            .limit(1)
            .fetchOne(s.ID)
    }

    /** Space 内部 id → uuid。 */
    open fun spaceUuidById(spaceId: Long): String? {
        if (spaceId <= 0L) return null
        val s = TenantSpaces.TENANT_SPACES
        return dsl.select(s.UUID)
            .from(s)
            .where(s.ID.eq(spaceId))
            .and(s.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(s.UUID)
    }

    /** 按 application_id 查询应用 client_id（用于缓存失效广播）。 */
    open fun findClientIdByApplicationId(applicationId: Long): String? {
        val app = AuthnApplications.AUTHN_APPLICATIONS
        return dsl.select(app.CLIENT_ID)
            .from(app)
            .where(app.ID.eq(applicationId))
            .and(app.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(app.CLIENT_ID)
    }

    /** 按 application_id 查询底层服务账号（SA）membership_id。 */
    open fun findServiceAccountMembershipIdByApplicationId(applicationId: Long): Long? {
        val m = net.uiam.db.tables.IdentityMemberships.IDENTITY_MEMBERSHIPS
        return dsl.select(m.ID)
            .from(m)
            .where(m.APPLICATION_ID.eq(applicationId))
            .and(m.DELETED_AT.isNull)
            .limit(1)
            .fetchOne(m.ID)
    }

    /**
     * 查询某自然人（owner_user_id = identity_identities.id）名下全部 ACTIVE 数字员工（跨租户/或按租户）。
     * 供人类 Owner 离职/禁用时触发 ORPHANED 孤儿化（ADR-6 / 修复原仅查 SA 的缺陷）。
     */
    open fun findActiveAgentsByOwnerUserId(ownerUserId: Long, tenantId: Long? = null): List<AgentIdentityEntity> {
        var cond: Condition = t.OWNER_USER_ID.eq(ownerUserId)
            .and(t.LIFECYCLE_STATUS.eq(AgentIdentityEntity.LIFECYCLE_ACTIVE))
            .and(t.DELETED_AT.isNull)
        if (tenantId != null) {
            cond = cond.and(t.TENANT_ID.eq(tenantId))
        }
        return dsl.select(*allFields)
            .from(table)
            .where(cond)
            .fetch(::map)
    }

    /**
     * 数字员工原生入组织树（ADR-1）：将主归属部门写入 org_membership_relations（MySQL + PG 便携写法）。
     */
    open fun upsertPrimaryOrgRelation(tenantId: Long, spaceId: Long, orgId: Long, membershipId: Long) {
        val rel = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
        val now = LocalDateTime.now()
        // 清理该 membership 在该租户的旧主部门标记（transferOwner 场景）
        dsl.update(rel)
            .set(rel.IS_PRIMARY, false)
            .set(rel.UPDATED_AT, now)
            .where(rel.TENANT_ID.eq(tenantId))
            .and(rel.MEMBERSHIP_ID.eq(membershipId))
            .and(rel.IS_PRIMARY.eq(true))
            .and(rel.ORG_ID.ne(orgId))
            .execute()

        val existingId = dsl.select(rel.ID)
            .from(rel)
            .where(rel.TENANT_ID.eq(tenantId))
            .and(rel.SPACE_ID.eq(spaceId))
            .and(rel.ORG_ID.eq(orgId))
            .and(rel.MEMBERSHIP_ID.eq(membershipId))
            .limit(1)
            .fetchOne(rel.ID)

        if (existingId != null) {
            dsl.update(rel)
                .set(rel.IS_PRIMARY, true)
                .set(rel.UPDATED_AT, now)
                .where(rel.ID.eq(existingId))
                .execute()
        } else {
            dsl.insertInto(rel)
                .set(rel.ID, nextId())
                .set(rel.UUID, UuidUtils.generateV7())
                .set(rel.TENANT_ID, tenantId)
                .set(rel.SPACE_ID, spaceId)
                .set(rel.ORG_ID, orgId)
                .set(rel.MEMBERSHIP_ID, membershipId)
                .set(rel.IS_PRIMARY, true)
                .set(rel.SORT_ORDER, 0)
                .set(rel.JOINED_AT, now)
                .set(rel.CREATED_AT, now)
                .set(rel.UPDATED_AT, now)
                .execute()
        }
    }

    /** Boolean → smallint（allow_delegation 列可空，null 透传）。 */
    private fun toShortNullable(flag: Boolean?): Short? = when (flag) {
        null -> null
        else -> if (flag) 1.toShort() else 0.toShort()
    }

    private fun toLocalDateTime(dateTime: OffsetDateTime?): LocalDateTime? {
        return dateTime?.toLocalDateTime()
    }
}
