package net.uiam.authz.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotEmpty
import jakarta.validation.constraints.Size
import net.uiam.authz.domain.enums.DataScopeEnum

/**
 * 更新角色请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class UpdateRoleReq(
    /**
     * 角色ID
     */
    @field:NotEmpty(message = "角色ID不能为空")
    val id: Long,

    /**
     * 角色名称
     */
    @field:NotBlank(message = "角色名称不能为空")
    @field:Size(max = 50, message = "角色名称长度不能超过50个字符")
    val name: String?,

    /**
     * 角色代码
     */
    @field:Size(max = 50, message = "角色代码长度不能超过50个字符")
    val code: String?,

    /**
     * 父角色 uuid（RBAC1 继承链；NULL=解绑父级成为根角色）
     */
    val parentRoleUuid: String? = null,

    /**
     * 持有主体数上限（RBAC2 基数约束；NULL=不限）
     */
    val maxMembers: Int? = null,

    /**
     * 数据权限范围（三态：缺省 null=保持不变；wire 值小写枚举）
     */
    val dataScope: DataScopeEnum?,

    /**
     * 自定义数据权限-组织 uuid 列表（仅 dataScope=custom 使用；随 dataScope 一并生效）
     */
    val dataScopeOrgIds: List<String>?,

    /**
     * 是否为新用户默认角色
     */
    val isDefault: Boolean?,

    /**
     * 角色描述
     */
    @field:Size(max = 500, message = "角色描述长度不能超过500个字符")
    val description: String?,

    /**
     * 排序号
     */
    val sort: Int?,

    /**
     * 备注说明
     */
    @field:Size(max = 500, message = "备注说明长度不能超过500个字符")
    val remark: String?
)
