package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 用户角色响应 DTO
 *
 * @author UIAM Team
 */
data class UserRoleResp(
    /** 关联ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 角色ID */
    @field:JsonProperty("role_id")
    val roleId: String? = null,

    /** 角色名称 */
    @field:JsonProperty("role_name")
    val roleName: String? = null,

    /** 角色代码 */
    @field:JsonProperty("role_code")
    val roleCode: String? = null,

    /** 是否内置角色 */
    @field:JsonProperty("is_builtin")
    val isBuiltin: Boolean = false
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
