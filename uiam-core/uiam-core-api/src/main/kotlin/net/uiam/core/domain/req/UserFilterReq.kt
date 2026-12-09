package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import tools.jackson.databind.JsonNode

/**
 * 创建保存筛选请求（Task 15）。
 *
 * owner 契约：请求体**没有** owner 字段——owner_user_id 恒取会话用户
 * （RequestContext.getUserId()），保存的筛选天然按所有者隔离。
 *
 * 校验契约（保存仅非空校验，不做编译校验）：
 * - name 非空（@NotBlank，框架 VALIDATION 路径，同 Task 11/12 风格）；
 * - filter 为完整搜索条件 JSON（含 `root` 条件树，与 /admv1/users/search 请求体同构），
 *   root 缺失/非对象 → VALIDATION_ERROR（控制器检查）；字段/选项合法性在搜索时才校验。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class CreateUserFilterReq(
    @field:NotBlank(message = "筛选名称不能为空")
    @field:Size(max = 100, message = "筛选名称长度不能超过100个字符")
    @field:JsonProperty("name")
    val name: String,

    /** 搜索条件 JSON（含非空 root 组），原始树透传存储 */
    @field:JsonProperty("filter")
    val filter: JsonNode? = null
)

/**
 * 更新保存筛选请求（patch 语义：null = 不修改）。
 *
 * 仅允许改 name / filter；owner 与归属空间不可变更。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
data class UpdateUserFilterReq(
    @field:Size(max = 100, message = "筛选名称长度不能超过100个字符")
    @field:JsonProperty("name")
    val name: String? = null,

    /** 搜索条件 JSON（含非空 root 组）；提供时整体替换 */
    @field:JsonProperty("filter")
    val filter: JsonNode? = null
)
