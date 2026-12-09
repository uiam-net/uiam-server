package net.uiam.dept.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import net.uiam.dept.domain.enums.OrganizationStatusEnum
import net.uiam.dept.domain.enums.OrganizationTypeEnum
import java.time.OffsetDateTime

/**
 * 组织响应
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class OrganizationResp(
    /**
     * 主键ID
     */
    val id: String?,

    /**
     * 内部数据库主键
     */
    @field:JsonIgnore
    val internalId: Long? = null,

    /**
     * 租户ID
     */
    val tenantId: String?,

    /**
     * 内部租户主键
     */
    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /**
     * 父组织ID
     */
    val parentId: String?,

    /**
     * 内部父组织主键
     */
    @field:JsonIgnore
    val internalParentId: Long? = null,

    /**
     * 组织类型
     */
    val type: OrganizationTypeEnum?,

    /**
     * 组织代码
     */
    val code: String?,

    /**
     * 组织名称
     */
    val name: String?,

    /**
     * 组织描述
     */
    val description: String?,

    /**
     * 负责人用户ID
     */
    val leaderId: String?,

    /**
     * 内部负责人主键
     */
    @field:JsonIgnore
    val internalLeaderId: Long? = null,

    /**
     * 父路径（用于快速查询，如：/1/2/3）
     */
    val parentPath: String?,

    /**
     * 树路径（用于快速查询）
     */
    val treePath: String?,

    /**
     * 层级路径
     */
    val path: String?,

    /**
     * 层级深度
     */
    val level: Int?,

    /**
     * 排序号
     */
    val sortOrder: Int?,

    /**
     * 状态（1-启用, 0-禁用）
     */
    val status: Int?,

    /**
     * 最大用户数限制
     */
    val quotaMaxUsers: Int?,

    /**
     * 最大下级部门数限制
     */
    val quotaMaxDepts: Int?,

    /**
     * 创建时间
     */
    val createdAt: OffsetDateTime?,

    /**
     * 更新时间
     */
    val updatedAt: OffsetDateTime?,

    /**
     * 是否为根节点（公司）
     */
    val isRoot: Boolean = false,

    /**
     * 是否启用
     */
    val isActive: Boolean = true,

    /**
     * 状态枚举
     */
    val statusEnum: OrganizationStatusEnum? = null
)
