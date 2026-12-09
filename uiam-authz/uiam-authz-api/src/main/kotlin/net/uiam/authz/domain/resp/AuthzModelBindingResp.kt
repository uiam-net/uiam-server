package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable

/**
 * 空间授权模型绑定（多模型权限系统管理契约）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AuthzModelBindingResp(

    /** 目标空间 */
    @field:JsonProperty("space")
    val space: AuthzSpaceBrief? = null,

    /** 生效模型：rbac / abac / acl */
    @field:JsonProperty("model")
    val model: String? = null,

    /**
     * 生效值继承自的空间（null=取自本行值；本期列 NOT NULL DEFAULT 'rbac'，恒为 null）
     */
    @field:JsonProperty("inherited_from")
    val inheritedFrom: AuthzSpaceBrief? = null,
) : Serializable
