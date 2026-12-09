package net.uiam.authn.domain.dto

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty
import java.time.OffsetDateTime

/**
 * API Key 内省响应
 *
 * 租户第三方服务调用 UIAM 验证 SK 有效性后返回的结果，
 * 可用于本地缓存（UTIS v1 资源方缓存上限：正缓存 ≤ 5s、负结果不缓存）。
 *
 * @author UIAM Team
 */
data class ApiKeyIntrospectResp(

    /** 是否有效 */
    val active: Boolean,

    /** Key UUID（凭证记录 UUID） */
    val keyId: String? = null,

    /** Key 内部主键 */
    @field:JsonIgnore
    val internalKeyId: Long? = null,

    /** 关联的成员 ID */
    val membershipId: String? = null,

    /** 关联成员内部主键 */
    @field:JsonIgnore
    val internalMembershipId: Long? = null,

    /** 租户 ID */
    val tenantId: String? = null,

    /** 租户内部主键 */
    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /** 租户代码（资源方侧映射 enterpriseId 的约定挂点：crm-{enterpriseId}） */
    @JsonProperty("tenant_code")
    val tenantCode: String? = null,

    /**
     * 主体用户标识：custom 模式为 key 创建者的用户名（membership.username），
     * full 模式即 key 所属 membership 的用户名。
     */
    val username: String? = null,

    /**
     * 资源方可直接当登录标识用的自然键：优先手机号，其次邮箱，最后用户名。
     */
    val identifier: String? = null,

    /** key 创建者 membership uuid */
    @JsonProperty("created_by")
    val createdBy: String? = null,

    /** key 创建者 membership 内部主键 */
    @field:JsonIgnore
    val internalCreatedBy: Long? = null,

    /** Key 名称 */
    val name: String? = null,

    /** 角色范围：full=全部角色, custom=指定角色 */
    @JsonProperty("role_scope")
    val roleScope: String? = null,

    /** 指定角色 ID 列表（仅 role_scope=custom 时有值） */
    @JsonProperty("role_ids")
    val roleIds: List<String>? = null,

    /**
     * 生效角色 uuid 列表：full 模式为所属 membership 的有效角色全集，
     * custom 模式与 role_ids 相同。资源方可据此翻译权限码。
     */
    @JsonProperty("effective_role_ids")
    val effectiveRoleIds: List<String>? = null,

    /** 过期时间 */
    @JsonProperty("expires_at")
    val expiresAt: OffsetDateTime? = null,

    /** 创建时间 */
    @JsonProperty("created_at")
    val createdAt: OffsetDateTime? = null,

    /** 最后使用时间 */
    @JsonProperty("last_used_at")
    val lastUsedAt: OffsetDateTime? = null,

    /** 关联成员对应的自然人身份 UUID（membership.identityId → identity_identities.uuid） */
    @JsonProperty("identity_uuid")
    val identityUuid: String? = null,

    /** 状态文本（有效时为 "active"，无效时为 null；与既有 active 布尔并存） */
    @JsonProperty("status")
    val status: String? = null
)
