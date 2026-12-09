package net.uiam.authz.domain.req

import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotBlank
import jakarta.validation.constraints.Size
import java.time.LocalDateTime

/**
 * 创建 ACL 条目请求（多模型权限系统管理契约）
 *
 * 主体用 uuid 表达（服务端解析为内部 id）；作用域由请求上下文决定。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class CreateAclEntryReq(

    /** 资源类型 */
    @field:NotBlank
    @field:Size(max = 50)
    @field:JsonProperty("resource_type")
    val resourceType: String,

    /** 目标资源 uuid */
    @field:NotBlank
    @field:JsonProperty("resource_uuid")
    val resourceUuid: String,

    /** 主体类型：USER / ORGANIZATION / GROUP / MACHINE */
    @field:NotBlank
    @field:JsonProperty("subject_type")
    val subjectType: String,

    /** 主体成员 uuid */
    @field:NotBlank
    @field:JsonProperty("subject_uuid")
    val subjectUuid: String,

    /** 动作/权限码（支持尾部 * 通配） */
    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("action")
    val action: String,

    /** 效果：PERMIT / DENY */
    @field:NotBlank
    @field:JsonProperty("effect")
    val effect: String,

    /** 过期时间（null=永久） */
    @field:JsonProperty("expires_at")
    val expiresAt: LocalDateTime? = null,
)

/**
 * 更新 ACL 条目请求（动作/效果/过期可变；资源与主体定位不可变）
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class UpdateAclEntryReq(

    @field:NotBlank
    @field:Size(max = 100)
    @field:JsonProperty("action")
    val action: String,

    @field:NotBlank
    @field:JsonProperty("effect")
    val effect: String,

    @field:JsonProperty("expires_at")
    val expiresAt: LocalDateTime? = null,
)
