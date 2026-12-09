package net.uiam.authn.domain.entity

import java.time.OffsetDateTime

/**
 * Scope 目录实体（integration-scenarios 038/054）
 *
 * scope 值的治理载体：应用的 allowed_scopes 只能引用目录内且启用的值。
 * tenant_id = 0 为平台级预置（各租户可见可用），其余租户各自隔离。
 *
 * @author UIAM Team
 */
data class ScopeEntity(
    var id: Long? = null,

    var uuid: String? = null,

    /** 归属租户（0 = 平台级预置） */
    var tenantId: Long = 0L,

    /** Scope 代码（如 crm.read；tenant 内唯一） */
    var code: String? = null,

    /** 展示名称 */
    var name: String? = null,

    /** 描述（语义 / 可调用 API 面） */
    var description: String? = null,

    /** 1=启用 0=停用（停用后新应用引用被拒） */
    var status: Int = 1,

    var createdAt: OffsetDateTime? = null,

    var updatedAt: OffsetDateTime? = null
) {
    companion object {
        const val PLATFORM_TENANT_ID = 0L
        const val STATUS_ENABLED = 1
        const val STATUS_DISABLED = 0
    }
}
