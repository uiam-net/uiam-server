package net.uiam.authn.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 社交登录用户信息
 *
 * @author UIAM Team
 */
data class UserSocialInfoResp(
    /** 第三方平台用户ID */
    @field:JsonProperty("provider_user_id")
    val providerUserId: String,

    /** 第三方平台 */
    @field:JsonProperty("provider")
    val provider: String,

    /** 用户昵称 */
    @field:JsonProperty("nickname")
    val nickname: String?,

    /** 用户头像 */
    @field:JsonProperty("avatar")
    val avatar: String?,

    /** 用户邮箱 */
    @field:JsonProperty("email")
    val email: String?,

    /** 用户手机号 */
    @field:JsonProperty("phone")
    val phone: String?,

    /** 用户性别 */
    @field:JsonProperty("sex")
    val sex: Int?,

    /** 省份 */
    @field:JsonProperty("province")
    val province: String?,

    /** 城市 */
    @field:JsonProperty("city")
    val city: String?,

    /** 国家 */
    @field:JsonProperty("country")
    val country: String?,

    /** 语言 */
    @field:JsonProperty("language")
    val language: String?,

    /** 原始数据 */
    @field:JsonProperty("raw_data")
    val rawData: Map<String, Any>? = null
)
