package net.uiam.authn.flow.repository

import java.time.LocalDateTime
import org.jooq.DSLContext
import org.jooq.Record
import org.springframework.stereotype.Repository
import net.uiam.authn.flow.domain.entity.AuthnFlowStageBindingEntity
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.AuthnFlowStageBindings
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils

/**
 * 流程-阶段绑定 Repository（17-authn-flow 域）
 *
 * 一行 = flow 内一个有序 stage 槽位，DB 约束 `uk_authn_fs_binding_order`
 * （flow_id, order_num）唯一——因此 [deleteByFlow] 为物理删除，保证
 * "flow 编辑整体删除后按新顺序重写"不会撞唯一约束；行映射查询一律带软删过滤。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Repository
open class AuthnFlowStageBindingRepository(
    private val dsl: DSLContext,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
) {

    private val t = AuthnFlowStageBindings.AUTHN_FLOW_STAGE_BINDINGS
    private val allFields = t.fields()

    /**
     * 某流程的全部绑定（order_num 升序，即执行顺序）
     */
    open fun listByFlowOrdered(flowId: Long): List<AuthnFlowStageBindingEntity> =
        dsl.select(*allFields)
            .from(t)
            .where(t.FLOW_ID.eq(flowId).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .orderBy(t.ORDER_NUM.asc())
            .fetch(::mapBinding)

    /**
     * 插入绑定（id/uuid/时间在仓储生成）
     */
    open fun insert(entity: AuthnFlowStageBindingEntity): AuthnFlowStageBindingEntity {
        val id = snowflakeIdGenerator.nextId()
        val uuid = entity.uuid ?: UuidUtils.generateV7()
        val now = LocalDateTime.now()
        dsl.insertInto(t)
            .set(t.ID, id)
            .set(t.UUID, uuid)
            .set(t.TENANT_ID, entity.tenantId)
            .set(t.FLOW_ID, entity.flowId)
            .set(t.STAGE_ID, entity.stageId)
            .set(t.ORDER_NUM, entity.orderNum)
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

    /**
     * 删除流程的全部绑定（物理删除：uk(flow_id, order_num) 含软删行，
     * 软删会阻塞"整体删除后重写"的 flow 编辑路径）
     */
    open fun deleteByFlow(flowId: Long) {
        dsl.deleteFrom(t)
            .where(t.FLOW_ID.eq(flowId).andTenantIdIfScoped(t))
            .execute()
    }

    private fun mapBinding(record: Record): AuthnFlowStageBindingEntity = AuthnFlowStageBindingEntity(
        id = record.get(t.ID),
        uuid = record.get(t.UUID),
        tenantId = record.get(t.TENANT_ID),
        flowId = record.get(t.FLOW_ID),
        stageId = record.get(t.STAGE_ID),
        orderNum = record.get(t.ORDER_NUM),
        createdBy = record.get(t.CREATED_BY),
        updatedBy = record.get(t.UPDATED_BY),
        createdAt = record.get(t.CREATED_AT),
        updatedAt = record.get(t.UPDATED_AT),
        deletedAt = record.get(t.DELETED_AT),
    )
}
