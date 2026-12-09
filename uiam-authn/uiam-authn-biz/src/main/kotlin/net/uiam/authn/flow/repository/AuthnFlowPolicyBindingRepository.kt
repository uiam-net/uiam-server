package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnFlowPolicyBindingEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnFlowPolicyBindings
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils

/**
 * 流程-策略绑定 Repository（17-authn-flow 域）
 *
 * 一行 = policy 与挂载点的关联：flow 级（flow_id 非空）或 binding 级
 * （stage_binding_id 非空）二选一。挂载点（flow/流程-阶段绑定）删除时
 * 由服务层级联清理（[deleteByFlow] / [deleteByStageBinding]，Task 12 补）；
 * 本仓储提供关联的写入、按挂载点列举与按挂载点清理。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnFlowPolicyBindingRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnFlowPolicyBindings.AUTHN_FLOW_POLICY_BINDINGS
    private val allFields = t.fields()

    /**
     * 某 flow 的 flow 级策略绑定（flow_id 非空）
     */
    open fun listByFlow(flowId: Long): List<AuthnFlowPolicyBindingEntity> =
        dsl.select(*allFields)
            .from(t)
            .where(t.FLOW_ID.eq(flowId).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .orderBy(t.ID.asc())
            .fetch(::mapBinding)

    /**
     * 删除某 flow 的 flow 级策略绑定（物理删除；uk 无本表约束但按
     * AuthnAppFlowBindingRepository 同一物理删除惯例，解绑后重绑不被残留行干扰）
     */
    open fun deleteByFlow(flowId: Long) {
        dsl.deleteFrom(t)
            .where(t.FLOW_ID.eq(flowId).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 删除某 flow 上指定 policy 的 flow 级绑定（物理删除；管理面单条解绑入口，
     * 与 [deleteByFlow] 的级联清理用途相区分）
     */
    open fun deleteByFlowAndPolicy(flowId: Long, policyId: Long) {
        dsl.deleteFrom(t)
            .where(t.FLOW_ID.eq(flowId).and(t.POLICY_ID.eq(policyId)).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 删除某流程-阶段绑定上的策略绑定（物理删除；flow 编辑/挂载点删除时的
     * 服务层级联清理入口——binding 级行 flow_id 为空，不在 [deleteByFlow] 覆盖内）
     */
    open fun deleteByStageBinding(stageBindingId: Long) {
        dsl.deleteFrom(t)
            .where(t.STAGE_BINDING_ID.eq(stageBindingId).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 删除某流程-阶段绑定上指定 policy 的绑定（物理删除；管理面单条解绑入口）
     */
    open fun deleteByStageBindingAndPolicy(stageBindingId: Long, policyId: Long) {
        dsl.deleteFrom(t)
            .where(
                t.STAGE_BINDING_ID.eq(stageBindingId)
                    .and(t.POLICY_ID.eq(policyId))
                    .andTenantIdIfScoped(t)
            )
            .execute()
    }

    /**
     * 某流程-阶段绑定的 binding 级策略绑定
     */
    open fun listByStageBinding(stageBindingId: Long): List<AuthnFlowPolicyBindingEntity> =
        dsl.select(*allFields)
            .from(t)
            .where(
                t.STAGE_BINDING_ID.eq(stageBindingId)
                    .and(t.DELETED_AT.isNull)
                    .andTenantIdIfScoped(t)
            )
            .orderBy(t.ID.asc())
            .fetch(::mapBinding)

    /**
     * 插入绑定（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnFlowPolicyBindingEntity): AuthnFlowPolicyBindingEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.FLOW_ID, entity.flowId)
            .set(t.STAGE_BINDING_ID, entity.stageBindingId)
            .set(t.POLICY_ID, entity.policyId)
            .set(t.NEGATE, entity.negate)
            .set(t.CREATED_BY, entity.createdBy)
            .set(t.UPDATED_BY, entity.updatedBy)
            .set(t.CREATED_AT, now)
            .set(t.UPDATED_AT, now)
            .execute()
        entity.id = id
        entity.uuid = uuid
        if (entity.createdAt == null) {
            entity.createdAt = now
            entity.updatedAt = now
        }
        return entity
    }

    private fun mapBinding(record: Record): AuthnFlowPolicyBindingEntity = AuthnFlowPolicyBindingEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        flowId = record.get(t.FLOW_ID),
        stageBindingId = record.get(t.STAGE_BINDING_ID),
        policyId = record.get(t.POLICY_ID),
        negate = record.get(t.NEGATE) ?: false,
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
