package net.uiam.authz.domain.req

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.NotNull
import jakarta.validation.constraints.Size
import net.uiam.authz.domain.enums.DataScopeEnum

/**
 * 创建角色请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class CreateRoleReq(
    /**
     * 租户ID
     */
    @field:NotNull(message = "租户ID不能为空")
    val tenantId: Long?,

    /**
     * 角色名称
     */
    @field:NotBlank(message = "角色名称不能为空")
    @field:Size(max = 50, message = "角色名称长度不能超过50个字符")
    val name: String?,

    /**
     * 角色代码（租户内唯一）
     */
    @field:Size(max = 50, message = "角色代码长度不能超过50个字符")
    val code: String?,

    /**
     * 父角色 uuid（RBAC1 继承链；NULL=根角色）
     */
    val parentRoleUuid: String? = null,

    /**
     * 持有主体数上限（RBAC2 基数约束；NULL=不限；只计直接分配）
     */
    val maxMembers: Int? = null,

    /**
     * 角色类型
     */
    val type: String? = "CUSTOM",

    /**
     * 数据权限范围（wire 值小写枚举：all/dept_and_sub/dept_only/self/custom；缺省 all）
     */
    val dataScope: DataScopeEnum? = DataScopeEnum.ALL,

    /**
     * 自定义数据权限-组织 uuid 列表（仅 dataScope=custom 使用）
     */
    val dataScopeOrgIds: List<String>? = null,

    /**
     * 是否为新用户默认角色
     */
    val isDefault: Boolean? = false,

    /**
     * 角色描述
     */
    @field:Size(max = 500, message = "角色描述长度不能超过500个字符")
    val description: String? = null,

    /**
     * 权限范围
     * system - 拥有所有权限
     * tenant - 拥有租户+空间权限
     * space  - 拥有空间权限
     * null   - 需要通过 role_permissions 表显式绑定
     */
    val allPermissionsScope: String? = null,

    /**
     * 排序号
     */
    val sort: Int? = 0,

    /**
     * 备注说明
     */
    @field:Size(max = 500, message = "备注说明长度不能超过500个字符")
    val remark: String? = null
)
