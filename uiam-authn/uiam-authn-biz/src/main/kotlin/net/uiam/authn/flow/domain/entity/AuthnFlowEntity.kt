package net.uiam.authn.flow.domain.entity

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 认证流程（flow）定义实体（17-authn-flow 域）
 *
 * 一行 = 一个可编排的认证流程：租户内以 [slug] 唯一，stage 有序绑定见
 * `authn_flow_stage_bindings`。`tenant_id = 0` 且 [system] = true 的行为
 * 系统内置流程（跨租户共享，不可删除），租户流程未显式定义同 slug 时回退使用。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
data class AuthnFlowEntity(

    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID（0=系统内置默认，跨租户共享） */
    var tenantId: Long? = null,
    /** 流程标识（租户内唯一，如 default-authentication） */
    var slug: String? = null,
    /** 显示名 */
    var name: String? = null,
    /** 用途分类（v1 仅 AUTHENTICATION） */
    var designation: String = "AUTHENTICATION",
    /** 是否启用 */
    var enabled: Boolean = true,
    /** 内置流程不可删除 */
    var system: Boolean = false,
    /** 描述 */
    var description: String? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否启用且未删除
     */
    fun isActive(): Boolean = enabled && deletedAt == null

    /**
     * 是否系统内置流程
     */
    fun isSystem(): Boolean = system
}
