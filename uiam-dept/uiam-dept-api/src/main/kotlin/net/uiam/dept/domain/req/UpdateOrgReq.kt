package net.uiam.dept.domain.req

import jakarta.validation.constraints.Size

/**
 * 更新组织请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class UpdateOrgReq(
    /**
     * 组织名称
     */
    @field:Size(min = 2, max = 100, message = "组织名称长度必须在2-100字符之间")
    val name: String?,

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
    val quotaMaxUsers: Int?,

    /**
     * 最大下级部门数限制
     */
    val quotaMaxDepts: Int?,

    /**
     * 排序号
     */
    val sortOrder: Int?,

    /**
     * 状态（1-启用, 0-禁用）
     */
    val status: Int?
)
