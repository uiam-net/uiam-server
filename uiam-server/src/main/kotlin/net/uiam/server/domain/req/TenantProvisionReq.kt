package net.uiam.server.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.Valid
import jakarta.validation.constraints.*
import java.time.OffsetDateTime

/**
 * 企业开通编排请求（spec 2026-09-07 A2）
 *
 * 幂等键 = code（同 code 重调逐节返回 EXISTED，不报错）。
 * roles.permissions 引用的权限码会自动并入权限登记集（幂等重导入返回 uuid）；
 * 若登记失败（如校验不过）则整单失败；未声明的引用码以 code 作为 name 兜底
 * 登记进首个空间——名称可读性差，正式使用请在 permissions 节显式声明。
 */
data class TenantProvisionReq(
    @field:NotBlank @field:Pattern(regexp = "^[a-z0-9-_]{3,50}$")
    val code: String,

    @field:NotBlank @field:Size(min = 2, max = 100)
    val name: String,

    @field:JsonProperty("expire_time")
    val expireTime: OffsetDateTime? = null,

    @field:JsonProperty("quota_users")
    val quotaUsers: Int = -1,

    @field:JsonProperty("quota_spaces")
    val quotaSpaces: Int = -1,

    @field:Valid
    val spaces: List<SpaceSpec>? = null,

    @field:Valid
    val admin: AdminSpec? = null,

    @field:Valid
    val roles: List<RoleSpec>? = null,

    @field:Valid
    val applications: List<ApplicationSpec>? = null,

    @field:Valid
    val connectors: List<ConnectorSpec>? = null,

    @field:Valid
    val permissions: List<PermissionSpec>? = null
) {
    /** 空间节；缺省 = staff(eiam) + portal(ciam) 两个 */
    data class SpaceSpec(
        @field:NotBlank @field:Size(max = 64) val code: String,
        @field:NotBlank @field:Size(max = 100) val name: String,
        @field:Pattern(regexp = "eiam|ciam") val mode: String = "eiam",
        @field:Pattern(regexp = "system|tenant|workspace|resource") val tier: String = "tenant"
    )

    /** 管理员节；mode=NEW 建号，LATER 跳过（后补走 POST /sysv1/tenants/{uuid}/admin）。EXISTING 已随 D1 删除。 */
    data class AdminSpec(
        @field:Pattern(regexp = "NEW|LATER") val mode: String = "NEW",
        @field:Size(min = 3, max = 50) @field:Pattern(regexp = "^[a-zA-Z0-9_-]+$") val username: String? = null,
        @field:Size(min = 8, max = 100) val password: String? = null,
        @field:Email val email: String? = null,
        @field:Pattern(regexp = "^1[3-9]\\d{9}$") val phone: String? = null,
        @field:JsonProperty("display_name") @field:Size(max = 50) val displayName: String? = null
    )

    /** 角色模板节：无 scope 自定义角色；permissions 为权限码，未登记的引用码自动并入登记集兜底导入 */
    data class RoleSpec(
        @field:NotBlank @field:Size(max = 50) val code: String,
        @field:NotBlank @field:Size(max = 50) val name: String,
        val description: String? = null,
        val permissions: List<String> = emptyList()
    )

    data class ApplicationSpec(
        @field:NotBlank @field:Pattern(regexp = "^[a-z0-9-]+$") val code: String,
        @field:NotBlank @field:Size(max = 100) val name: String,
        @field:JsonProperty("app_type") @field:Pattern(regexp = "WEB|SPA|NATIVE|SERVICE") val appType: String = "WEB",
        @field:JsonProperty("redirect_uris") val redirectUris: List<String> = emptyList(),
        @field:JsonProperty("grant_types") val grantTypes: List<String> = emptyList(),
        val scopes: List<String> = emptyList(),
        @field:JsonProperty("default_space_code") @field:Size(max = 64) val defaultSpaceCode: String? = null,
        val description: String? = null
    )

    data class ConnectorSpec(
        @field:NotBlank @field:Size(max = 32) val type: String,
        @field:NotBlank @field:Size(max = 64) @field:JsonProperty("space_code") val spaceCode: String,
        val name: String? = null,
        val enabled: Boolean = true,
        val config: Map<String, Any> = emptyMap()
    )

    data class PermissionSpec(
        @field:NotBlank @field:Size(min = 2, max = 100) val code: String,
        @field:NotBlank @field:Size(max = 100) val name: String,
        @field:Pattern(regexp = "menu|button|api|data") val type: String = "api",
        @field:JsonProperty("space_code") @field:Size(max = 64) val spaceCode: String? = null,
        val path: String? = null,
        val method: String? = null,
        val description: String? = null
    )
}
