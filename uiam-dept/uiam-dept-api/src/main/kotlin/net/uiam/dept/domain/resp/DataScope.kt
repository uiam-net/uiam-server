package net.uiam.dept.domain.resp

import net.uiam.dept.domain.enums.DataScopeTypeEnum

/**
 * 数据范围DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class DataScope {
    /**
     * 数据范围类型
     */
    var type: DataScopeTypeEnum? = null

    /**
     * 组织ID（用于DEPT_ONLY、DEPT_AND_SUB）
     */
    var deptId: String? = null

    /**
     * 层级路径（用于DEPT_AND_SUB查询）
     */
    var path: String? = null

    /**
     * 用户ID（用于SELF）
     */
    var userId: String? = null

    /**
     * 自定义组织ID列表（用于CUSTOM）
     */
    var customDeptIds: List<String>? = null

    companion object {
        /**
         * 创建全部数据范围
         */
        fun all(): DataScope {
            return DataScope().apply {
                type = DataScopeTypeEnum.ALL
            }
        }

        /**
         * 创建本部门及子部门数据范围
         */
        fun deptAndSub(deptId: String, path: String): DataScope {
            return DataScope().apply {
                type = DataScopeTypeEnum.DEPT_AND_SUB
                this.deptId = deptId
                this.path = path
            }
        }

        /**
         * 创建本部门数据范围
         */
        fun deptOnly(deptId: String): DataScope {
            return DataScope().apply {
                type = DataScopeTypeEnum.DEPT_ONLY
                this.deptId = deptId
            }
        }

        /**
         * 创建本人数据范围
         */
        fun self(userId: String): DataScope {
            return DataScope().apply {
                type = DataScopeTypeEnum.SELF
                this.userId = userId
            }
        }
    }

    override fun toString(): String {
        return "DataScope(type=$type, deptId=$deptId, path=$path, userId=$userId)"
    }
}
