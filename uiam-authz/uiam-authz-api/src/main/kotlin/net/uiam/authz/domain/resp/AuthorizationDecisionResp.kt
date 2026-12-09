package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 授权判定结果（多模型权限系统调试/解释契约）
 *
 * 仅管理面调试端点输出；业务放行判定走进程内 `IPolicyDecisionService`。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthorizationDecisionResp(

    /** 判定值：PERMIT / DENY / NOT_APPLICABLE */
    @field:JsonProperty("decision")
    val decision: String? = null,

    /** 产出判定的模型：rbac / abac / acl（路由层 fail-closed 时为 null） */
    @field:JsonProperty("model")
    val model: String? = null,

    /** 人读解释 */
    @field:JsonProperty("reason")
    val reason: String? = null,

    /** 命中的策略/条目 uuid（RBAC 恒 null） */
    @field:JsonProperty("matched_policy_uuid")
    val matchedPolicyUuid: String? = null,
) : Serializable
