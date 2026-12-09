package net.uiam.core.service.attribute

import org.springframework.stereotype.Component
import net.uiam.core.repository.MembershipRepository
import net.uiam.metadata.attribute.service.AttributeValueCascadePort

/**
 * 扩展属性值级联清理适配器（core 侧实现 metadata 端口）
 *
 * 桥接 metadata 域属性删除级联 → MembershipRepository 双库 JSON 原语。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Component
class AttributeValueCascadeAdapter(
    private val membershipRepository: MembershipRepository
) : AttributeValueCascadePort {

    override fun clearValuesForToken(tenantId: Long, spaceId: Long, token: String) {
        membershipRepository.clearExtensionKeyFromAllMemberships(tenantId, spaceId, token)
    }
}
