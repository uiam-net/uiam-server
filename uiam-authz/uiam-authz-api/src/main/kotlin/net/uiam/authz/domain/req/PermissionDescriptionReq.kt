package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.Max
import jakarta.validation.constraints.Min
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/** AI 生成缺失权限描述的请求（生成只读，不落库） */
data class PermissionDescriptionGenerateReq(
    /** 权限类型过滤（menu/button/api/data），空 = 不过滤 */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 单次生成上限（同步接口有界，防长请求） */
    @field:Min(value = 1, message = "max_count 最小为 1")
    @field:Max(value = 200, message = "max_count 最大为 200")
    @field:JsonProperty("max_count")
    val maxCount: Int = 50
)

/** 应用描述建议请求：唯一写库入口，逐条走权限更新路径（系统权限会被拒绝） */
data class PermissionDescriptionApplyReq(
    @field:Size(min = 1, message = "应用清单不能为空")
    @field:JsonProperty("items")
    val items: List<Item> = emptyList()
) {
    data class Item(
        @field:NotBlank(message = "权限 ID 不能为空")
        @field:JsonProperty("permission_id")
        val permissionId: String,

        @field:NotBlank(message = "描述不能为空")
        @field:Size(max = 500, message = "描述最长 500 字符")
        @field:JsonProperty("description")
        val description: String
    )
}
