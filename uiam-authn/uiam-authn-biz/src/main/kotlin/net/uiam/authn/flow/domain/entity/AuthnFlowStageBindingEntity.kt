package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 流程-阶段绑定实体（17-authn-flow 域）
 *
 * 一行 = flow 内一个有序 stage 槽位：[flowId] + [orderNum] 唯一（DB 约束
 * `uk_authn_fs_binding_order`），[stageId] 指向参数化配置实例。
 * 执行顺序即 [orderNum] 升序；变更走"按 flow 整体删除后重写"。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnFlowStageBindingEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 所属认证流程ID */
    var flowId: Long? = null,
    /** 绑定的认证阶段ID */
    var stageId: Long? = null,
    /** 阶段执行顺序（flow 内唯一，升序执行） */
    var orderNum: Int? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否有效（绑定表无 enabled 开关，未软删即有效）
     */
    fun isActive(): Boolean = deletedAt == null
}
