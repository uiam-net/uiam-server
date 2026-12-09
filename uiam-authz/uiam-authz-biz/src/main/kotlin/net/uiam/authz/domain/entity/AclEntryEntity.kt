package net.uiam.authz.domain.entity

import net.uiam.authz.domain.enums.PolicyEffectEnum
import java.time.LocalDateTime
import java.io.Serializable

/**
 * ACL 资源授权条目实体（多模型权限系统）
 *
 * 一行 = 一条资源级直接授权：某主体（用户/组织/组/机器）对某资源（类型+uuid）
 * 的某动作被 [effect]。不经角色，属最小粒度授权。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
data class AclEntryEntity(
    var id: Long? = null,
    var uuid: String? = null,
    /** 租户ID */
    var tenantId: Long? = null,
    /** 空间ID（null=租户全局条目） */
    var spaceId: Long? = null,
    /** 资源类型（如 document、space） */
    var resourceType: String? = null,
    /** 目标资源 uuid */
    var resourceUuid: String? = null,
    /** 主体类型（USER/ORGANIZATION/GROUP/MACHINE，同 SubjectTypeEnum 存储值） */
    var subjectType: String? = null,
    /** 主体内部 id */
    var subjectId: Long? = null,
    /** 动作/权限码，支持尾部 * 通配 */
    var action: String? = null,
    /** 效果：PERMIT / DENY（存储大写字符串） */
    var effect: String = "PERMIT",
    /** 过期时间（null=永久有效） */
    var expiresAt: LocalDateTime? = null,
    var createdBy: Long? = null,
    var updatedBy: Long? = null,
    var deletedBy: Long? = null,
    var createdAt: LocalDateTime? = null,
    var updatedAt: LocalDateTime? = null,
    var deletedAt: LocalDateTime? = null,
) : Serializable {

    /**
     * 是否拒绝型条目（deny-override 组合的关键标记）
     */
    fun isDeny(): Boolean = effect == PolicyEffectEnum.DENY.name

    /**
     * 效果枚举视图
     */
    fun effectEnum(): PolicyEffectEnum? = PolicyEffectEnum.fromString(effect)
}
