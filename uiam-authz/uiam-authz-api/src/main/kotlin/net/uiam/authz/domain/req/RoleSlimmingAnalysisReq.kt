package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 角色瘦身分析请求（role-mining S6）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class RoleSlimmingAnalysisReq(

    /** 观察窗口天数（默认 30，服务端钳 1..365） */
    @field:JsonProperty("days")
    val days: Int? = null,
) : Serializable
