package net.uiam.authn.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.media.Schema

/**
 * 替换应用（Service Account）角色请求
 *
 * 应用视角角色管理的请求体：roleIds 为角色 uuid 列表（全量替换语义），
 * 空数组表示清空该应用 SA 的全部直接角色（此后 M2M 请求按空角色集拒绝）。
 *
 * @author UIAM Team
 */
@Schema(description = "替换应用角色请求（全量替换，空数组清空）")
data class ApplicationRolesReq(
    @field:Schema(description = "角色 uuid 列表（全量替换，空数组清空）", example = "[\"0192a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b\"]")
    @field:JsonProperty("role_ids")
    val roleIds: List<String> = emptyList()
)
