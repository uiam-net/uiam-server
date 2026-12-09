package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * ACL 资源授权条目（多模型权限系统管理契约）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AclEntryResp(

    /** 条目 uuid */
    @field:JsonProperty("uuid")
    val uuid: String? = null,

    /** 绑定空间（null=租户全局条目） */
    @field:JsonProperty("space")
    val space: AuthzSpaceBrief? = null,

    /** 资源类型 */
    @field:JsonProperty("resource_type")
    val resourceType: String? = null,

    /** 目标资源 uuid */
    @field:JsonProperty("resource_uuid")
    val resourceUuid: String? = null,

    /** 主体类型：USER / ORGANIZATION / GROUP / MACHINE */
    @field:JsonProperty("subject_type")
    val subjectType: String? = null,

    /** 主体（uuid 键控 + 用户名快照） */
    @field:JsonProperty("subject")
    val subject: SubjectBrief? = null,

    /** 动作/权限码（支持尾部 * 通配） */
    @field:JsonProperty("action")
    val action: String? = null,

    /** 效果：PERMIT / DENY */
    @field:JsonProperty("effect")
    val effect: String? = null,

    /** 过期时间（null=永久） */
    @field:JsonProperty("expires_at")
    val expiresAt: LocalDateTime? = null,

    /** 创建时间 */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 主体简引
     */
    data class SubjectBrief(

        /** 成员 uuid */
        @field:JsonProperty("uuid")
        val uuid: String? = null,

        /** 用户名（授权时点快照） */
        @field:JsonProperty("username")
        val username: String? = null,
    ) : Serializable
}
