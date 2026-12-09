package net.uiam.core.domain.req

import com.fasterxml.jackson.annotation.JsonProperty

import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size

/**
 * 创建空间请求
 *
 * @author UIAM Team
 * @since 1.0.0
 */
data class SpaceCreateReq(
    @field:NotBlank(message = "空间代码不能为空")
    @field:Size(max = 255, message = "空间代码长度不能超过255个字符")
    @field:JsonProperty("code")
    val code: String,

    @field:NotBlank(message = "空间名称不能为空")
    @field:Size(max = 255, message = "空间名称长度不能超过255个字符")
    @field:JsonProperty("name")
    val name: String,

    @field:NotBlank(message = "认证模式不能为空")
    @field:Size(max = 20, message = "认证模式长度不能超过20个字符")
    @field:JsonProperty("mode")
    val mode: String = "eiam",  // eiam 或 ciam

    @field:Size(max = 500, message = "空间描述长度不能超过500个字符")
    @field:JsonProperty("description")
    val description: String? = null,

    /** 保护级别：SYSTEM=系统内置（不可删除），CUSTOM=用户创建 */
    @field:JsonProperty("protection")
    val protection: String = "CUSTOM",

    /** 空间分级：system/tenant/workspace/resource */
    @field:JsonProperty("tier")
    val tier: String = "tenant"
)
