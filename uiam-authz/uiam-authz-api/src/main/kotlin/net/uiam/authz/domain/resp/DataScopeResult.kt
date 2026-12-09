package net.uiam.authz.domain.resp

import net.uiam.authz.domain.enums.DataScopeEnum

/**
 * 数据权限结果DTO
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class DataScopeResult(
    /**
     * 数据范围类型
     */
    var type: DataScopeEnum? = null,

    /**
     * 组织 uuid 列表（DEPT_ONLY=主组织；DEPT_AND_SUB=主组织子树；CUSTOM=勾选组织集）
     */
    var deptIds: List<String> = emptyList(),

    /**
     * 用户ID（用于本人数据范围；内部数字 ID 的字符串形）
     */
    var userId: String? = null,

    /**
     * 主组织 uuid（DEPT 档位回填，便于排查）
     */
    var orgId: String? = null
) {
    companion object {
        /**
         * 创建全部数据范围
         */
        fun all(): DataScopeResult {
            return DataScopeResult(type = DataScopeEnum.ALL)
        }

        /**
         * 创建仅本人数据范围
         */
        fun self(userId: Long): DataScopeResult {
            return DataScopeResult(
                type = DataScopeEnum.SELF,
                userId = userId.toString()
            )
        }

        /**
         * 创建本部门数据范围
         */
        fun deptOnly(deptId: Long): DataScopeResult {
            return DataScopeResult(
                type = DataScopeEnum.DEPT_ONLY,
                deptIds = listOf(deptId.toString())
            )
        }

        /**
         * 创建本部门及子部门数据范围
         */
        fun deptAndSub(deptIds: List<Long>): DataScopeResult {
            return DataScopeResult(
                type = DataScopeEnum.DEPT_AND_SUB,
                deptIds = deptIds.map { it.toString() }
            )
        }

        /**
         * 创建自定义数据范围
         */
        fun custom(deptIds: List<Long>): DataScopeResult {
            return DataScopeResult(
                type = DataScopeEnum.CUSTOM,
                deptIds = deptIds.map { it.toString() }
            )
        }
    }

    override fun toString(): String {
        return "DataScopeResult(type=$type, deptIds=${deptIds.size}, userId=$userId)"
    }
}
