package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 授权域空间简引（uuid 键控，Ref 通用形态；授权域内共享）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthzSpaceBrief(

    /** 空间 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** 空间代码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 空间名称 */
    @field:JsonProperty("name")
    val name: String? = null,
) : Serializable
