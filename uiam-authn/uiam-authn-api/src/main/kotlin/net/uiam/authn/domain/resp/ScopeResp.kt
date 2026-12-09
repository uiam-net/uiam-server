package net.uiam.authn.domain.resp

import io.swagger.v3.oas.annotations.media.Schema
import java.io.Serializable
import java.time.OffsetDateTime

/**
 * Scope 目录响应契约（integration-scenarios 038/054）
 *
 * UUID-only 对外契约：自标识用 uuid（String），内部雪花 id 不出网（AGENTS.md 硬规则）。
 *
 * @author UIAM Team
 */
@Schema(description = "Scope 目录条目")
data class ScopeResp(
    @field:Schema(description = "Scope UUID", required = true)
    val uuid: String,

    @field:Schema(description = "Scope 代码", example = "crm.read", required = true)
    val code: String,

    @field:Schema(description = "Scope 名称", example = "CRM 只读", required = true)
    val name: String,

    @field:Schema(description = "Scope 描述")
    val description: String? = null,

    @field:Schema(description = "是否平台级预置（平台预置各租户只读）")
    val platform: Boolean = false,

    @field:Schema(description = "状态", allowableValues = ["ENABLED", "DISABLED"])
    val status: String = "ENABLED",

    @field:Schema(description = "创建时间")
    val createdAt: OffsetDateTime,

    @field:Schema(description = "更新时间")
    val updatedAt: OffsetDateTime
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
