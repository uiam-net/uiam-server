package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 权限树节点响应 DTO
 *
 * @author UIAM Team
 */
data class PermissionTreeNodeResp(
    /** 权限ID */
    @field:JsonProperty("id")
    val id: String? = null,

    /** 父权限ID */
    @field:JsonProperty("parent_id")
    val parentId: String? = null,

    /** 权限名称 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 权限类型 */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 权限代码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 权限路径 */
    @field:JsonProperty("path")
    val path: String? = null,

    /** HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 排序顺序 */
    @field:JsonProperty("sort_order")
    val sortOrder: Int = 0,

    /** 子节点 */
    @field:JsonProperty("children")
    val children: List<PermissionTreeNodeResp> = emptyList()
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
