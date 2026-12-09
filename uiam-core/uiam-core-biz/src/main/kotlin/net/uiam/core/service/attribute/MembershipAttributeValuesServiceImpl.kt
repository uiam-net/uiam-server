package net.uiam.core.service.attribute

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import tools.jackson.core.type.TypeReference
import tools.jackson.databind.json.JsonMapper
import net.uiam.core.context.RequestContext
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.entity.AttributeOptionEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.metadata.attribute.domain.resp.AttributeValueResp
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.service.AttributeServiceImpl
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.attribute.repository.AttributeRolePermissionRepository
import net.uiam.core.repository.MembershipRepository

/**
 * 成员扩展属性值服务实现（Task 12 值链路）。
 *
 * 关键语义：
 * - replaceFieldValues：逐 fieldUuid 门禁（resolveAccess 纯函数复用自 [AttributeServiceImpl]
 *   伴生对象；roleIds 空集 = 继承默认可见+可编辑，供公开注册流程复用）→
 *   [AttributeValueValidator.buildDocument] → ObjectMapper 序列化 → 先 mergeExtensions
 *   后 removeExtensionKeys，同一事务；两者皆空跳过写。
 * - getFieldValues / enrichListValues：批量读 extensions + 按字段批量取选项，
 *   option_value → 选项 uuid 反向翻译；孤儿值原样返回、optionUuid(s) = null
 *   （MULTISELECT 任一元素翻译不到 → 整体 optionUuids = null，value 原样）。
 * - validateRequiredOnCreate：required 字段缺失值（null/""/空数组）→ 400。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Service
open class MembershipAttributeValuesServiceImpl(
    private val attributeRepository: AttributeRepository,
    private val rolePermissionRepository: AttributeRolePermissionRepository,
    private val membershipRepository: MembershipRepository,
    private val validator: AttributeValueValidator,
) : IMembershipAttributeValuesService {

    /** Jackson 3（应用运行时无 Jackson 2 ObjectMapper bean，与迁移 Runner 同款本地构建）。 */
    private val jsonMapper = JsonMapper.builder().findAndAddModules().build()

    // ================================ 写 ================================

    @Transactional
    override fun replaceFieldValues(
        tenantId: Long,
        spaceId: Long,
        membershipId: Long,
        values: Map<String, Any?>,
        roleIds: List<Long>
    ): Int {
        // 逐字段门禁：不可见 → 403 PERMISSION_DENIED；可见但不可编辑 → 403 NOT_EDITABLE
        for (fieldUuid in values.keys) {
            val field = attributeRepository.findByUuid(fieldUuid)
                ?.takeIf { it.tenantId == tenantId && it.spaceId == spaceId }
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")
            val fieldId = field.id
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")
            val access = AttributeServiceImpl.resolveAccess(overrides = resolveOverrides(tenantId, spaceId, fieldId, roleIds))
            throwError(
                should = !access.visible,
                errorCode = ErrorCodeEnum.ATTRIBUTE_PERMISSION_DENIED,
                "无权访问该字段: %s", field.displayName ?: fieldUuid
            )
            throwError(
                should = !access.editable,
                errorCode = ErrorCodeEnum.ATTRIBUTE_NOT_EDITABLE,
                "字段不可编辑: %s", field.displayName ?: fieldUuid
            )
        }

        if (values.isEmpty()) return 0

        val (mergeDoc, removalTokens) = validator.buildDocument(spaceId, values)

        // 先 merge 后 remove（binding 顺序）；返回受影响行数以 mergeExtensions 计
        val affected = if (mergeDoc.isNotEmpty()) {
            membershipRepository.mergeExtensions(membershipId, jsonMapper.writeValueAsString(mergeDoc))
        } else {
            0
        }
        if (removalTokens.isNotEmpty()) {
            membershipRepository.removeExtensionKeys(membershipId, removalTokens)
        }
        return affected
    }

    // ================================ 读 ================================

    override fun getFieldValues(membership: MembershipEntity, roleIds: List<Long>): List<AttributeValueResp> {
        val membershipId = membership.id ?: return emptyList()
        val tenantId = membership.tenantId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "成员缺少租户上下文: $membershipId")
        val spaceId = membership.spaceId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "成员缺少空间上下文: $membershipId")

        val visibleFields = visibleFields(tenantId, spaceId, roleIds)
        val document = readDocuments(listOf(membershipId))[membershipId] ?: emptyMap()
        return translate(visibleFields, optionsByFieldId(visibleFields), document)
    }

    override fun enrichListValues(memberships: List<MembershipEntity>): Map<Long, List<AttributeValueResp>> {
        val valid = memberships.filter { it.id != null && it.tenantId != null && it.spaceId != null }
        if (valid.isEmpty()) return emptyMap()

        val documents = readDocuments(valid.map { it.id!! })

        val result = LinkedHashMap<Long, List<AttributeValueResp>>()
        for ((context, group) in valid.groupBy { it.tenantId!! to it.spaceId!! }) {
            val (tenantId, spaceId) = context
            val listVisibleFields = attributeRepository.listBySpace(tenantId, spaceId)
                .filter { it.listVisible }
            if (listVisibleFields.isEmpty()) {
                group.forEach { result[it.id!!] = emptyList() }
                continue
            }
            val options = optionsByFieldId(listVisibleFields)
            for (membership in group) {
                result[membership.id!!] = translate(listVisibleFields, options, documents[membership.id!!] ?: emptyMap())
            }
        }
        return result
    }

    // ================================ 创建必填校验 ================================

    override fun validateRequiredOnCreate(spaceId: Long, values: Map<String, Any?>) {
        val tenantId = RequestContext.requireTenantId()
        val requiredFields = attributeRepository.listBySpace(tenantId, spaceId).filter { it.required }
        for (field in requiredFields) {
            val fieldUuid = field.uuid ?: continue
            if (isRemovalValue(values[fieldUuid])) {
                throwError(
                    ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                    "必填字段缺失: %s", field.displayName ?: fieldUuid
                )
            }
        }
    }

    // ================================ 私有辅助 ================================

    /** roleIds 空集 = 无覆盖行 = 继承默认（不查权限表）；非空则按字段取角色覆盖行。 */
    private fun resolveOverrides(tenantId: Long, spaceId: Long, fieldId: Long, roleIds: List<Long>) =
        if (roleIds.isEmpty()) {
            emptyList()
        } else {
            rolePermissionRepository.listByFieldAndRoles(tenantId, spaceId, fieldId, roleIds)
        }

    /** 当前角色集合可见的活行字段（listBySpace 已按 sort_order 排序）。 */
    private fun visibleFields(tenantId: Long, spaceId: Long, roleIds: List<Long>): List<AttributeEntity> {
        return attributeRepository.listBySpace(tenantId, spaceId).filter { field ->
            val fieldId = field.id ?: return@filter false
            AttributeServiceImpl.resolveAccess(overrides = resolveOverrides(tenantId, spaceId, fieldId, roleIds))
                .visible
        }
    }

    /** 批量读 extensions 并解析为 token → 值 文档（null/坏 JSON 容忍为空文档）。 */
    private fun readDocuments(membershipIds: List<Long>): Map<Long, Map<String, Any?>> {
        if (membershipIds.isEmpty()) return emptyMap()
        return membershipRepository.listExtensionsByIds(membershipIds).mapValues { (_, json) ->
            runCatching {
                jsonMapper.readValue(json, object : TypeReference<Map<String, Any?>>() {})
            }.getOrNull() ?: emptyMap()
        }
    }

    /** 选项型字段批量取选项，非选项型字段不参与。 */
    private fun optionsByFieldId(fields: List<AttributeEntity>): Map<Long, List<AttributeOptionEntity>> {
        val optionFieldIds = fields
            .filter { AttributeValueTypeEnum.fromCode(it.valueType)?.isOptionBased == true }
            .mapNotNull { it.id }
        if (optionFieldIds.isEmpty()) return emptyMap()
        return attributeRepository.listOptionsByFieldIds(optionFieldIds)
    }

    /**
     * 文档 → 值响应列表：仅返回有存储值的字段；SELECT/MULTISELECT 反向翻译
     * option_value → 选项 uuid，孤儿值 value 原样、optionUuid(s) = null。
     */
    private fun translate(
        fields: List<AttributeEntity>,
        optionsByFieldId: Map<Long, List<AttributeOptionEntity>>,
        document: Map<String, Any?>
    ): List<AttributeValueResp> {
        return fields.mapNotNull { field ->
            val fieldId = field.id ?: return@mapNotNull null
            val stored = document[AttributeValueValidator.token(fieldId)] ?: return@mapNotNull null
            when (AttributeValueTypeEnum.fromCode(field.valueType)) {
                AttributeValueTypeEnum.SELECT -> {
                    val value = stored as? String ?: return@mapNotNull null
                    val optionUuid = optionsByFieldId[fieldId].orEmpty()
                        .firstOrNull { it.optionValue == value && !it.uuid.isNullOrBlank() }
                        ?.uuid
                    toResp(field, value, optionUuid = optionUuid)
                }
                AttributeValueTypeEnum.MULTISELECT -> {
                    val values = stored as? List<*> ?: return@mapNotNull null
                    val uuidByValue = LinkedHashMap<String, String>()
                    optionsByFieldId[fieldId].orEmpty().forEach { option ->
                        if (!option.optionValue.isNullOrBlank() && !option.uuid.isNullOrBlank()) {
                            uuidByValue.putIfAbsent(option.optionValue!!, option.uuid!!)
                        }
                    }
                    // 任一元素翻译不到（含非字符串）→ 整体视为孤儿值：value 原样、optionUuids = null
                    val translated = values.map { element -> (element as? String)?.let { uuidByValue[it] } }
                    val optionUuids = if (values.isNotEmpty() && translated.all { it != null }) {
                        translated.filterNotNull()
                    } else {
                        null
                    }
                    toResp(field, values, optionUuids = optionUuids)
                }
                else -> toResp(field, stored)
            }
        }
    }

    private fun toResp(
        field: AttributeEntity,
        value: Any?,
        optionUuid: String? = null,
        optionUuids: List<String>? = null
    ): AttributeValueResp = AttributeValueResp(
        fieldUuid = field.uuid.orEmpty(),
        fieldKey = field.fieldKey.orEmpty(),
        displayName = field.displayName ?: field.fieldKey.orEmpty(),
        category = field.category.orEmpty(),
        valueType = field.valueType.orEmpty(),
        value = value,
        optionUuid = optionUuid,
        optionUuids = optionUuids,
    )

    /** null / 空串 / 空数组 视为"无值"（与 [AttributeValueValidator] 删除语义一致）。 */
    private fun isRemovalValue(value: Any?): Boolean =
        value == null || value == "" || (value is List<*> && value.isEmpty())
}
