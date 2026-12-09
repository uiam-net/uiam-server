package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 流程-策略绑定实体（17-authn-flow 域）
 *
 * 一行 = 一条 policy 与挂载点的关联：[flowId]（flow 级）或
 * [stageBindingId]（binding 级）二选一（服务层校验），[policyId] 指向
 * 策略实例，[negate] 反转单条判定结果。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnFlowPolicyBindingEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 绑定的认证流程ID（flow 级挂载，与 stageBindingId 二选一） */
    var flowId: Long? = null,
    /** 绑定的流程-阶段绑定ID（binding 级挂载，与 flowId 二选一） */
    var stageBindingId: Long? = null,
    /** 绑定的认证策略ID */
    var policyId: Long? = null,
    /** 是否取反判定结果 */
    var negate: Boolean = false,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否 flow 级挂载（flow_id 非空）
     */
    fun isFlowLevel(): Boolean = flowId != null

    /**
     * 是否有效（绑定表无 enabled 开关，未软删即有效）
     */
    fun isActive(): Boolean = deletedAt == null
}
