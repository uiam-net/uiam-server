package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建权限请求
 *
 * @author UIAM Team
 */
data class PermissionCreateReq(
    /** 权限代码 */
    @field:NotBlank(message = "权限代码不能为空")
    @field:Size(min = 2, max = 100, message = "权限代码长度必须在2-100字符之间")
    @field:JsonProperty("code")
    val code: String,

    /** 权限名称 */
    @field:NotBlank(message = "权限名称不能为空")
    @field:Size(min = 2, max = 100, message = "权限名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String,

    /** 权限类型 */
    @field:JsonProperty("type")
    val type: String = "api",

    /** 权限分类 */
    @field:JsonProperty("category")
    val category: String? = null,

    /** 父权限ID */
    @field:JsonProperty("parent_id")
    val parentId: String? = null,

    /** 权限路径 */
    @field:JsonProperty("path")
    val path: String? = null,

    /** HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 权限描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 排序顺序 */
    @field:JsonProperty("sort_order")
    val sortOrder: Int = 0
)

/**
 * 更新权限请求
 *
 * @author UIAM Team
 */
data class PermissionUpdateReq(
    /** 权限名称 */
    @field:Size(min = 2, max = 100, message = "权限名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String? = null,

    /** 权限分类 */
    @field:JsonProperty("category")
    val category: String? = null,

    /** 权限路径 */
    @field:JsonProperty("path")
    val path: String? = null,

    /** HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 权限描述 */
    @field:JsonProperty("description")
    val description: String? = null,

    /** 排序顺序 */
    @field:JsonProperty("sort_order")
    val sortOrder: Int? = null,

    /** 状态 */
    @field:JsonProperty("status")
    val status: Int? = null
)
