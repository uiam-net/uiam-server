package net.uiam.authn.domain.dto

import com.fasterxml.jackson.annotation.JsonAlias
import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import java.time.OffsetDateTime

data class CreateApiKeyReq(
    @field:NotBlank(message = "名称不能为空")
    @field:Size(max = 100, message = "名称长度不能超过100个字符")
    val name: String,

    /** 过期时间，null 表示永不过期 */
    @param:JsonProperty("expires_at")
    @field:JsonAlias("expiresAt")
    val expiresAt: OffsetDateTime? = null,

    /** 角色范围："full" 继承全部角色（默认），"custom" 限定指定角色 */
    @param:JsonProperty("role_scope")
    @field:JsonAlias("roleScope")
    val roleScope: String = "full",

    /** 页面单选角色时使用的角色 UUID */
    @param:JsonProperty("role_id")
    @field:JsonAlias("roleId")
    val roleId: String? = null,

    /** 兼容旧版多选角色入参，仅 roleScope="custom" 时有效 */
    @param:JsonProperty("role_ids")
    @field:JsonAlias("roleIds")
    val roleIds: List<String?>? = null
) {
    fun usesCustomRoleScope(): Boolean = roleScope == "custom"

    fun normalizedRoleIds(): List<String>? {
        val normalized = buildList {
            roleId
                ?.trim()
                ?.takeIf { value -> value.isNotBlank() }
                ?.let(::add)

            roleIds
                ?.mapNotNull { it?.trim()?.takeIf { value -> value.isNotBlank() } }
                ?.let(::addAll)
        }.distinct()

        return normalized.ifEmpty { null }
    }

    fun normalizedSingleRoleId(): String? {
        val normalized = normalizedRoleIds() ?: return null
        return normalized.singleOrNull()
    }
}
