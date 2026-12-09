package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 数据权限响应 DTO
 *
 * @author UIAM Team
 */
data class DataPermissionResp(
    /** ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 租户ID */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /** 数据权限代码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 数据权限名称 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 数据范围类型 */
    @field:JsonProperty("scope_type")
    val scopeType: String? = null,

    /** 范围表达式 */
    @field:JsonProperty("scope_expression")
    val scopeExpression: String? = null,

    /** 描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 是否系统预置 */
    @field:JsonProperty("is_system")
    val isSystem: Boolean = false
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
