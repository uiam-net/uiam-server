package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 用户端可见的应用分组响应 DTO。
 *
 * 仅列出当前用户可见应用所属的分组（已与可见性集合取交集），并给出每个分组下
 * 当前用户可见的应用数（`appCount`）。不含任何分组管理字段。
 *
 * @author UIAM Team
 */
@Schema(description = "用户端可见应用分组")
data class UserAppGroupResp(

    @field:Schema(description = "分组 uuid（对外唯一标识）")
    @field:JsonProperty("uuid")
    val uuid: String,

    @field:Schema(description = "分组名称")
    @field:JsonProperty("name")
    val name: String?,

    @field:Schema(description = "分组编码")
    @field:JsonProperty("code")
    val code: String?,

    @field:Schema(description = "当前用户在该分组下可见的应用数")
    @field:JsonProperty("appCount")
    val appCount: Int,
)
