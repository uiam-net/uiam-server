package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建身份源请求
 *
 * @author UIAM Team
 */
data class IdentitySourceCreateReq(
    @field:NotBlank(message = "身份源名称不能为空")
    @field:Size(min = 2, max = 100, message = "名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String,

    @field:NotBlank(message = "身份源类型不能为空")
    @field:JsonProperty("type")
    val type: String,

    @field:Size(max = 50, message = "编码长度不能超过50字符")
    @field:JsonProperty("code")
    val code: String? = null,

    @field:JsonProperty("config")
    val config: String? = null,

    /** 归属空间 uuid（缺省 = 租户级身份源） */
    @field:JsonProperty("space_uuid")
    val spaceUuid: String? = null,

    /** 是否启用透传认证（ERP 侧口令校验代理） */
    @field:JsonProperty("pass_through_auth_enabled")
    val passThroughAuthEnabled: Boolean = false,

    /** 是否启用向 ERP 源回写 */
    @field:JsonProperty("writeback_enabled")
    val writebackEnabled: Boolean = false,
)

/**
 * 更新身份源请求
 *
 * @author UIAM Team
 */
data class IdentitySourceUpdateReq(
    @field:Size(min = 2, max = 100, message = "名称长度必须在2-100字符之间")
    @field:JsonProperty("name")
    val name: String? = null,

    @field:JsonProperty("config")
    val config: String? = null,

    @field:JsonProperty("status")
    val status: Int? = null,

    @field:JsonProperty("sync_enabled")
    val syncEnabled: Boolean? = null,

    /** 是否启用透传认证（ERP 侧口令校验代理） */
    @field:JsonProperty("pass_through_auth_enabled")
    val passThroughAuthEnabled: Boolean? = null,

    /** 是否启用向 ERP 源回写 */
    @field:JsonProperty("writeback_enabled")
    val writebackEnabled: Boolean? = null,
)
