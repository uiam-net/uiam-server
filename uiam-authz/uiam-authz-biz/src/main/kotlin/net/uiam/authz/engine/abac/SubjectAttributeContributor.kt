package net.uiam.authz.engine.abac

import org.jooq.DSLContext
import org.springframework.stereotype.Component
import net.uiam.authz.domain.model.AuthorizationRequest
import net.uiam.db.tables.OrgMembershipRelations

/**
 * 主体属性贡献者：`subject.userId` / `subject.username` / `subject.organizationIds`
 *
 * organizationIds 取自组织成员关系（org_membership_relations.membership_id，
 * 与 subject.userId 同键：均为 identity_memberships.id），供 ACL 组织条目匹配与
 * ABAC 条件。查询失败返回空集（属性缺失不中断判定，fail-closed 由策略语义兜底）。
 *
 * TODO(P2): 补充 groupIds（用户组）、position 等 membership 属性。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Component
class SubjectAttributeContributor(
    private val dsl: DSLContext,
) : AttributeContributor {

    override fun namespace(): String = AbacConditionEvaluator.NAMESPACE_SUBJECT

    override fun contribute(request: AuthorizationRequest): Map<String, Any?> {
        val attributes = mutableMapOf<String, Any?>(
            "userId" to request.subject.userId,
        )
        request.subject.attributes[ATTRIBUTE_USERNAME]?.let { attributes[ATTRIBUTE_USERNAME] = it }
        attributes[ORGANIZATION_IDS_ATTRIBUTE] = findOrganizationIds(request.subject.userId)
        return attributes
    }

    /** 用户（membership）所属组织 id 集合 */
    private fun findOrganizationIds(userId: Long): List<Long> {
        return try {
            val t = OrgMembershipRelations.ORG_MEMBERSHIP_RELATIONS
            dsl.select(t.ORG_ID)
                .from(t)
                .where(t.MEMBERSHIP_ID.eq(userId))
                .fetch(0, Long::class.java)
        } catch (ex: Exception) {
            emptyList()
        }
    }

    companion object {
        const val ATTRIBUTE_USERNAME = "username"
        const val ORGANIZATION_IDS_ATTRIBUTE = "organizationIds"
        const val GROUP_IDS_ATTRIBUTE = "groupIds"
    }
}
