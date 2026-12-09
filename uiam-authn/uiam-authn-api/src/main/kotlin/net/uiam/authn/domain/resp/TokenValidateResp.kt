package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import java.io.Serializable

/**
 * Token 验证响应 DTO
 *
 * @author UIAM Team
 */
data class TokenValidateResp(
    /**
     * Token 是否有效
     */
    var valid: Boolean? = null,

    /**
     * 用户ID
     */
    var userId: String? = null,

    /**
     * 内部用户ID
     */
    @field:JsonIgnore
    var internalUserId: Long? = null,

    /**
     * 用户名
     */
    var username: String? = null,

    /**
     * 租户ID
     */
    var tenantId: String? = null,

    /**
     * 内部租户ID
     */
    @field:JsonIgnore
    var internalTenantId: Long? = null,

    /**
     * 空间ID
     */
    var spaceId: String? = null,

    /**
     * 内部空间ID
     */
    @field:JsonIgnore
    var internalSpaceId: Long? = null,

    /**
     * 用户角色列表
     */
    var roles: List<String>? = null,

    /**
     * 用户权限列表
     */
    var permissions: List<String>? = null,

    /**
     * Token 过期时间（Unix 时间戳，秒）
     */
    var expireTime: Long? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
