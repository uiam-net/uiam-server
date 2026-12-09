package net.uiam.bridge.sync

import org.springframework.stereotype.Service
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.dept.service.IOrganizationService
import net.uiam.metadata.attribute.repository.AttributeRepository

/**
 * 用户同步处理器（erp 员工 → UIAM 成员）
 *
 * 条目形状：`{ external_id, username, display_name, email?, phone?, avatar_url?, position_code?,
 * position_name?, org_external_ids?, primary_org_external_id?, custom_attributes?, status }`
 *
 * 执行序（失败即整条回滚，无半写状态）：
 * 1. 组织外部引用在**任何写入前**解析（未知 → external_mapping_not_found）；
 * 2. 创建（createWithProfile + avatar/position 二段持久化）或更新（画像字段盖写 updateMembership）；
 * 3. custom_attributes 按 field_key → 字段 uuid 翻译后经 replaceFieldValues 写入；
 * 4. 组织关系：缺的 addMember（主组织 isPrimary）、过期且**归本源托管**的 removeMember、主组织 setPrimaryOrg；
 * 5. status 最后走 membershipBaseService.update 级联更新（禁用事件 + 会话吊销）。
 *
 * @author UIAM Team
 */
@Service
open class UserSyncHandler(
    private val bindingSupport: BridgeBindingSupport,
    private val membershipInternalService: IMembershipInternalService,
    private val membershipRepository: MembershipRepository,
    private val membershipBaseService: IMembershipBaseService,
    private val attributeValuesService: IMembershipAttributeValuesService,
    private val organizationService: IOrganizationService,
    private val attributeRepository: AttributeRepository,
) : BridgeEntitySyncHandler {

    override val entityType: BridgeEntityType = BridgeEntityType.USER

    override fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome {
        val externalId = bindingSupport.requiredText(item, KEY_EXTERNAL_ID)
        val username = bindingSupport.requiredText(item, KEY_USERNAME)
        val spaceId = source.spaceId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源未绑定空间，无法同步用户: $externalId")
        val tenantId = requireNotNull(source.tenantId)

        // 组织引用先解析（任何写入前）：未知 external id → 条目失败
        val primaryExternalId = bindingSupport.text(item, KEY_PRIMARY_ORG_EXTERNAL_ID)
        val desiredOrgs = bindingSupport.stringList(item, KEY_ORG_EXTERNAL_IDS).orEmpty().associateWith { orgExternalId ->
            bindingSupport.findByExternalId(source, BridgeEntityType.ORG, orgExternalId)?.internalId
                ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "组织映射不存在: $orgExternalId")
        }.toMutableMap()
        // 主组织可不在 org_external_ids 里（ERP 语义）：解析后并入期望集合，保证先建关系再提升主组织
        val primaryOrgId = primaryExternalId?.let {
            desiredOrgs.getOrPut(it) {
                bindingSupport.findByExternalId(source, BridgeEntityType.ORG, it)?.internalId
                    ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "组织映射不存在: $it")
            }
        }

        val hash = bindingSupport.payloadHash(item)
        val lookup = bindingSupport.lookupBinding(source, BridgeEntityType.USER, externalId, hash) {
            membershipInternalService.getByExternalId(tenantId, externalId)?.id
        }
        lookup.outcome?.let { return it }

        val binding = lookup.binding
        val membershipId: Long = if (binding == null) {
            // 新建：createWithProfile（external_id 落 membership.external_id）+ avatar/position 二段持久化
            val member = membershipInternalService.createWithProfile(
                tenantId,
                spaceId,
                username,
                bindingSupport.text(item, KEY_EMAIL),
                bindingSupport.text(item, KEY_PHONE),
                bindingSupport.text(item, KEY_DISPLAY_NAME),
                MembershipEntity.MEMBER_TYPE_STANDARD,
                externalId,
            )
            val createdId = member.id
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员内部ID缺失: $externalId")
            member.avatarUrl = bindingSupport.text(item, KEY_AVATAR_URL)
            member.positionCode = bindingSupport.text(item, KEY_POSITION_CODE)
            member.positionName = bindingSupport.text(item, KEY_POSITION_NAME)
            membershipRepository.updateMembership(member)
            bindingSupport.insertBinding(source, BridgeEntityType.USER, externalId, createdId, hash)
            createdId
        } else {
            // 更新 / 接管：画像字段盖写到已加载实体（avatar/position 同段持久化）
            val existingId = binding.internalId
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "绑定内部ID缺失: $externalId")
            val member = membershipRepository.findMembershipById(existingId)
                ?: throwError(ErrorCodeEnum.EXTERNAL_MAPPING_NOT_FOUND, "绑定的成员不存在: $externalId")
            member.username = username
            member.email = bindingSupport.text(item, KEY_EMAIL)
            member.phone = bindingSupport.text(item, KEY_PHONE)
            member.displayName = bindingSupport.text(item, KEY_DISPLAY_NAME)
            member.avatarUrl = bindingSupport.text(item, KEY_AVATAR_URL)
            member.positionCode = bindingSupport.text(item, KEY_POSITION_CODE)
            member.positionName = bindingSupport.text(item, KEY_POSITION_NAME)
            membershipRepository.updateMembership(member)
            bindingSupport.markSynced(binding.id!!, hash)
            existingId
        }

        // 扩展属性：field_key → 字段 uuid（未知 → 条目失败）
        bindingSupport.stringMap(item, KEY_CUSTOM_ATTRIBUTES)?.let { attributes ->
            val values = attributes.entries.associate { (fieldKey, value) ->
                val field = attributeRepository.findByFieldKey(tenantId, spaceId, fieldKey)
                    ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldKey")
                (field.uuid
                    ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性 uuid 缺失: $fieldKey")) to value
            }
            if (values.isNotEmpty()) {
                attributeValuesService.replaceFieldValues(tenantId, spaceId, membershipId, values, roleIds = emptyList())
            }
        }

        applyOrgRelations(source, membershipId, spaceId, desiredOrgs, primaryExternalId, primaryOrgId)

        // status 最后落：级联禁用事件 + 会话吊销
        bindingSupport.statusInt(item)?.let { status ->
            membershipBaseService.update(membershipId, null, status)
        }
        return if (binding == null) BridgeUpsertOutcome.CREATED else BridgeUpsertOutcome.UPDATED
    }

    /** 组织关系同步：缺的补（主组织 isPrimary）、本源托管过期的删、主组织提升。 */
    private fun applyOrgRelations(
        source: IdentitySourceEntity,
        membershipId: Long,
        spaceId: Long,
        desiredOrgs: Map<String, Long>,
        primaryExternalId: String?,
        primaryOrgId: Long?,
    ) {
        val desiredOrgIds = desiredOrgs.values.toSet()
        val currentOrgIds = organizationService.getOrganizationsByMembership(membershipId, spaceId)
            .mapNotNull { it.internalId }
            .toSet()
        desiredOrgs.forEach { (orgExternalId, orgId) ->
            if (orgId !in currentOrgIds) {
                organizationService.addMember(orgId, membershipId, spaceId, isPrimary = orgExternalId == primaryExternalId)
            }
        }
        // 过期关系只删归本源托管的组织（其他来源的组织关系不动）
        if (currentOrgIds.isNotEmpty()) {
            val sourceBound = bindingSupport.findByInternalIds(source, BridgeEntityType.ORG, currentOrgIds).keys
            sourceBound.filterNot { it in desiredOrgIds }.forEach { orgId ->
                organizationService.removeMember(orgId, membershipId, spaceId)
            }
        }
        primaryOrgId?.let { organizationService.setPrimaryOrg(membershipId, it, spaceId) }
    }

    private companion object {
        const val KEY_EXTERNAL_ID = "external_id"
        const val KEY_USERNAME = "username"
        const val KEY_DISPLAY_NAME = "display_name"
        const val KEY_EMAIL = "email"
        const val KEY_PHONE = "phone"
        const val KEY_AVATAR_URL = "avatar_url"
        const val KEY_POSITION_CODE = "position_code"
        const val KEY_POSITION_NAME = "position_name"
        const val KEY_ORG_EXTERNAL_IDS = "org_external_ids"
        const val KEY_PRIMARY_ORG_EXTERNAL_ID = "primary_org_external_id"
        const val KEY_CUSTOM_ATTRIBUTES = "custom_attributes"
    }
}
