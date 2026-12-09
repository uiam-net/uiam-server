package net.uiam.dept.domain.req

import net.uiam.dept.domain.enums.OrganizationTypeEnum
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建组织请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class CreateOrgReq(
    /**
     * 租户 uuid
     */
    val tenantId: String,

    /**
     * 父组织 uuid（可选，根节点为null）
     */
    val parentId: String?,

    /**
     * 组织类型
     */
    val type: OrganizationTypeEnum,

    /**
     * 组织代码（可选）
     */
    @field:Size(min = 3, max = 50, message = "组织代码长度必须在3-50字符之间")
    val code: String?,

    /**
     * 组织名称
     */
    @field:NotBlank(message = "组织名称不能为空")
    @field:Size(min = 2, max = 100, message = "组织名称长度必须在2-100字符之间")
    val name: String,

    /**
     * 组织描述
     */
    val description: String?,

    /**
     * 负责人 uuid
     */
    val leaderId: String?,

    /**
     * 最大用户数限制
     */
    val quotaMaxUsers: Int? = 0,

    /**
     * 最大下级部门数限制
     */
    val quotaMaxDepts: Int? = 0,

    /**
     * 排序号
     */
    val sortOrder: Int? = 0
)
