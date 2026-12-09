package net.uiam.server.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 企业开通清单（spec 2026-09-07 A2）。
 * status 取值：CREATED / EXISTED / UPSERTED（实码不产出 SKIPPED——
 * default_space_code 解析不到时静默跳过绑定，见手册 §4 坑位 6）。
 * client_secret 仅本次返回，服务端不可再查。
 *
 * 各 Section 均为同文件顶层 data class（不嵌套）：uuid-only 契约守卫
 * （UuidOnlyRespContractTest）排除类名含 `$` 的嵌套类，顶层类才能经
 * 本类字段 / List 泛型递归纳入守卫扫描。
 */
data class TenantProvisionResp(
    val tenant: TenantSection,
    val spaces: List<SpaceSection> = emptyList(),
    val admin: AdminSection? = null,
    val roles: List<ItemSection> = emptyList(),
    val applications: List<ApplicationSection> = emptyList(),
    val connectors: List<ConnectorSection> = emptyList(),
    val permissions: List<PermissionSection> = emptyList()
)

data class TenantSection(val uuid: String, val code: String, val status: String)

data class SpaceSection(val uuid: String, val code: String, val mode: String, val status: String)

data class AdminSection(
    @field:JsonProperty("membership_uuid") val membershipUuid: String,
    val username: String,
    val status: String
)

data class ItemSection(val uuid: String?, val code: String, val status: String)

data class ApplicationSection(
    val uuid: String,
    @field:JsonProperty("client_id") val clientId: String,
    @field:JsonProperty("client_secret") val clientSecret: String?,
    val status: String
)

/** connector 以 type+space_code 标识（spec A2 connectors 节），无 uuid/code。 */
data class ConnectorSection(
    @field:JsonProperty("space_code") val spaceCode: String,
    val type: String,
    val status: String
)

data class PermissionSection(val code: String, val status: String)
