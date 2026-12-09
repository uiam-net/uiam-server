package net.uiam.authz.engine.acl

import java.time.OffsetDateTime
import org.springframework.stereotype.Component
import net.uiam.authz.domain.entity.AclEntryEntity
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.enums.PolicyEffectEnum
import net.uiam.authz.domain.enums.SubjectTypeEnum
import net.uiam.authz.domain.model.AuthorizationDecision
import net.uiam.authz.domain.model.AuthorizationModel
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.authz.engine.ActionMatcher
import net.uiam.authz.repository.AclEntryRepository

/**
 * ACL 授权模型（多模型权限系统）
 *
 * 1. 按资源（类型 + uuid）取作用域内条目（租户全局 + 绑定空间，仓储缓存）；
 * 2. 过滤主体命中与 action 通配，剔除已过期条目；
 * 3. deny-override 组合：任一 DENY 命中即拒，否则首个 PERMIT，否则 NOT_APPLICABLE。
 *
 * 主体匹配：
 * - USER/MACHINE → subject_id == request.subject.userId；
 * - ORGANIZATION/GROUP → request.subject.attributes 的 `organizationIds`/`groupIds`
 *   （List<Long>，由属性贡献者注入）包含 subject_id。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class AclAuthorizationModel(
    private val aclEntryRepository: AclEntryRepository,
) : AuthorizationModel {

    override fun type(): AuthzModelTypeEnum = AuthzModelTypeEnum.ACL

    override fun evaluate(request: AuthorizationRequest): AuthorizationDecision {
        val tenantId = request.tenantId
            ?: return AuthorizationDecision.notApplicable(type(), "无租户上下文，无条目可匹配")
        val resourceUuid = request.resource.uuid
            ?: return AuthorizationDecision.notApplicable(type(), "ACL 判定要求具体资源 uuid")

        val entries = aclEntryRepository.findActiveEntries(
            tenantId, request.spaceId, request.resource.type, resourceUuid
        )
        val candidates = entries.filter { matches(it, request) }

        var permitHit: AclEntryEntity? = null
        for (entry in candidates) {
            if (entry.effectEnum() == PolicyEffectEnum.DENY) {
                return AuthorizationDecision.deny(
                    type(),
                    "ACL 命中拒绝条目: ${entry.action}",
                    matchedPolicyUuid = entry.uuid,
                )
            }
            if (permitHit == null) {
                permitHit = entry
            }
        }
        return permitHit?.let {
            AuthorizationDecision(
                value = AuthorizationDecision.DecisionValue.PERMIT,
                model = type(),
                reason = "ACL 命中允许条目: ${it.action}",
                matchedPolicyUuid = it.uuid,
            )
        } ?: AuthorizationDecision.notApplicable(type(), "ACL 无条目命中")
    }

    /** action 通配命中 且 主体命中 且 未过期 */
    private fun matches(entry: AclEntryEntity, request: AuthorizationRequest): Boolean {
        val action = entry.action ?: return false
        if (!ActionMatcher.matches(action, request.action)) {
            return false
        }
        val expiresAt = entry.expiresAt
        if (expiresAt != null && expiresAt.isBefore(OffsetDateTime.now().toLocalDateTime())) {
            return false
        }
        return subjectMatches(entry, request)
    }

    /** 主体匹配（见类 KDoc 的类型矩阵） */
    private fun subjectMatches(entry: AclEntryEntity, request: AuthorizationRequest): Boolean {
        val subjectId = entry.subjectId ?: return false
        val subjectType = SubjectTypeEnum.fromString(entry.subjectType) ?: return false
        return when (subjectType) {
            SubjectTypeEnum.USER, SubjectTypeEnum.MACHINE -> subjectId == request.subject.userId
            SubjectTypeEnum.ORGANIZATION -> subjectId in subjectIdList(request, ORGANIZATION_IDS_ATTRIBUTE)
            SubjectTypeEnum.GROUP -> subjectId in subjectIdList(request, GROUP_IDS_ATTRIBUTE)
        }
    }

    private fun subjectIdList(request: AuthorizationRequest, attribute: String): List<Long> {
        val raw = request.subject.attributes[attribute] as? List<*> ?: return emptyList()
        return raw.filterIsInstance<Long>()
    }

    companion object {
        /** 主体属性中所属组织 id 集合的键（List<Long>） */
        const val ORGANIZATION_IDS_ATTRIBUTE = "organizationIds"

        /** 主体属性中所属组 id 集合的键（List<Long>） */
        const val GROUP_IDS_ATTRIBUTE = "groupIds"
    }
}
