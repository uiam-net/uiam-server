package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 应用-流程绑定实体（17-authn-flow 域）
 *
 * 一行 = 一个应用在某用途（designation）下解析到的目标流程：登录发起时按
 * `tenant_id + flow_slug` 解析目标 flow。`uk_authn_app_flow` 保证
 * （application_id, designation）唯一；无绑定的应用回退 designation 默认流程。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnAppFlowBindingEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 应用ID */
    var applicationId: Long? = null,
    /** 用途分类（v1 仅 AUTHENTICATION） */
    var designation: String = "AUTHENTICATION",
    /** 绑定的流程标识（tenant_id + flow_slug 解析目标流程） */
    var flowSlug: String,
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
