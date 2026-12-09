package net.uiam.core.domain.query

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 成员高级搜索条件树 DTO（扩展属性后端,Task 13）。
 *
 * 结构约定（Jackson 多态的简化实现）：
 * - [UserSearchCriteria.root] 是根组;组内 `conditions` 的每个节点都是 [UserSearchCondition]。
 * - 节点判别规则:`logic != null` 即组节点（此时 `conditions` 为子节点列表）,
 *   否则为叶子节点（`field` 固定字段 / `fieldUuid` 扩展属性 + `operator` + `value`）。
 * - 所有可选字段带默认值,缺省 JSON 可直接反序列化。
 *
 * 类型 × 操作符矩阵（编译器 MembershipFilterCompiler 按此校验,违例 → 41409）：
 *
 * | 字段/类型            | 支持的操作符                                                                  | 值形态 |
 * |----------------------|-------------------------------------------------------------------------------|--------|
 * | username/email/phone/display_name | eq/neq/like/in                                  | String / List&lt;String&gt;（like 为字面包含,%/_ 无通配义） |
 * | member_type          | eq/neq/in                                                                     | String / List&lt;String&gt; |
 * | status               | eq/in                                                                         | Int / List&lt;Int&gt; |
 * | created_at/updated_at | eq/neq/gt/gte/lt/lte/between                                                  | yyyy-MM-dd 或 ISO 日期时间字符串（日期转当日 00:00） |
 * | role_uuid            | eq/in                                                                         | 角色 uuid（服务端翻译为内部 roleId） |
 * | 自定义 text          | eq/neq/in/like/gt/gte/lt/lte/is_empty/is_not_empty                             | String（文本比较,无 between） |
 * | 自定义 number        | eq/neq/in/gt/gte/lt/lte/between/is_empty/is_not_empty                          | 数字或数字字符串（数值比较） |
 * | 自定义 date          | eq/neq/in/like/gt/gte/lt/lte/is_empty/is_not_empty                             | yyyy-MM-dd（文本字典序比较,无 between） |
 * | 自定义 select        | eq/neq/in/contains_any                                                        | 选项 uuid（eq/neq/in）/ 选项 uuid 数组（contains_any）;服务端翻译为 option_value |
 * | 自定义 multiselect/label | contains_any/contains_all/is_empty/is_not_empty                             | 选项 uuid 数组（服务端翻译） |
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Schema(description = "成员高级搜索请求（条件树 + 分页排序）")
data class UserSearchCriteria(
    @field:Schema(description = "搜索条件树根组", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:JsonProperty("root")
    val root: UserSearchGroup,

    @field:Schema(description = "页码(1-based)", example = "1", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_num")
    val pageNum: Long = 1,

    @field:Schema(description = "每页大小", example = "20", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("page_size")
    val pageSize: Long = 20,

    @field:Schema(
        description = "排序字段白名单: created_at/updated_at/username/display_name",
        example = "created_at",
        requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    @field:JsonProperty("sort_by")
    val sortBy: String? = null,

    @field:Schema(description = "排序方向: asc/desc", example = "desc", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("sort_direction")
    val sortDirection: String? = null
)

/**
 * 条件树根组。`logic` 取值 and/or/not:
 * - and/or:至少一个子节点,子条件按逻辑归约;
 * - not:恰好一个子节点,取反。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Schema(description = "搜索条件组(and/or/not)")
data class UserSearchGroup(
    @field:Schema(description = "组合逻辑: and/or/not", example = "and", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:JsonProperty("logic")
    val logic: String,

    @field:Schema(description = "子节点列表(组节点或叶子节点)", requiredMode = Schema.RequiredMode.REQUIRED)
    @field:JsonProperty("conditions")
    val conditions: List<UserSearchCondition> = emptyList()
)

/**
 * 条件树节点。`logic != null` 即嵌套组节点（复用 conditions 字段）;
 * 否则为叶子节点,由 field(固定字段)/fieldUuid(扩展属性)+ operator + value 构成。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Schema(description = "搜索条件节点(组节点或叶子节点)")
data class UserSearchCondition(
    @field:Schema(
        description = "非空表示这是组节点(and/or/not);为空表示叶子节点",
        example = "and",
        requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    @field:JsonProperty("logic")
    val logic: String? = null,

    @field:Schema(description = "子节点列表(仅组节点使用)", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("conditions")
    val conditions: List<UserSearchCondition>? = null,

    @field:Schema(
        description = "固定字段名白名单: username/email/phone/display_name/member_type/status/created_at/updated_at/role_uuid",
        example = "username",
        requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    @field:JsonProperty("field")
    val field: String? = null,

    @field:Schema(description = "扩展属性 uuid(与 field 二选一)", requiredMode = Schema.RequiredMode.NOT_REQUIRED)
    @field:JsonProperty("field_uuid")
    val fieldUuid: String? = null,

    @field:Schema(
        description = "操作符: eq/neq/like/in/between/gt/gte/lt/lte/contains_any/contains_all/is_empty/is_not_empty(类型×操作符矩阵见类注释)",
        example = "eq",
        requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    @field:JsonProperty("operator")
    val operator: String? = null,

    @field:Schema(
        description = "比较值: 标量或数组(eq/in/between/contains_* 传数组时为 List)",
        requiredMode = Schema.RequiredMode.NOT_REQUIRED
    )
    @field:JsonProperty("value")
    val value: Any? = null
) {
    /** 是否是组节点（判别规则:logic 非空）。 */
    val isGroup: Boolean get() = logic != null
}
