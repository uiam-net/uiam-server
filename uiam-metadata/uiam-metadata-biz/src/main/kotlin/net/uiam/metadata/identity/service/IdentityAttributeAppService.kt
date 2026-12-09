package net.uiam.metadata.identity.service

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.domain.enums.AttributeCategoryEnum
import net.uiam.metadata.attribute.repository.AttributeRepository
import net.uiam.metadata.identity.repository.IdentityAttributeValueRepository
import tools.jackson.databind.ObjectMapper
import tools.jackson.core.type.TypeReference

/**
 * 述人属性端点服务（分层存储宪法 Wave 4 后半的 uiam-server 侧）：
 * schema 读面 = 空间属性体系（LABEL 类排除——标签走 identities/tags）；
 * 值袋 = identity_attribute_values（identity 维一行，值为公共形态：select/multiselect =
 * 选项 uuid）。写语义与 starter TCK 参考规格一致：先全量校验后落袋（原子）、
 * null/空列表 = 清空该字段、未知字段/选项/类型 → 400。
 */
@Service
class IdentityAttributeAppService(
    private val attributeRepository: AttributeRepository,
    private val valueRepository: IdentityAttributeValueRepository,
    private val objectMapper: ObjectMapper,
) {

    fun listFields(tenantId: Long, spaceId: Long): List<IdentityFieldView> =
        attributeRepository.listBySpace(tenantId, spaceId)
            .filter { it.isLabel.not() }
            .map { field ->
                IdentityFieldView(
                    uuid = field.uuid ?: "",
                    name = field.displayName ?: "",
                    category = field.category ?: "",
                    valueType = field.valueType ?: "",
                    options = attributeRepository.listOptionsByFieldId(field.id!!).map { option ->
                        IdentityOptionView(uuid = option.uuid ?: "", label = option.optionLabel ?: "")
                    },
                )
            }

    fun values(tenantId: Long, spaceId: Long, identityId: Long): Map<String, Any?> {
        val json = valueRepository.findByIdentity(tenantId, spaceId, identityId) ?: return emptyMap()
        return objectMapper.readValue(json, object : TypeReference<Map<String, Any?>>() {})
    }

    @Transactional
    fun replaceValues(tenantId: Long, spaceId: Long, identityId: Long, values: Map<String, Any?>) {
        // 先全量校验（原子性），后落袋
        values.forEach { (fieldUuid, value) ->
            val field = attributeRepository.findByUuid(fieldUuid)
                ?.takeIf { it.tenantId == tenantId && it.spaceId == spaceId && it.deletedAt == null }
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "未知属性字段: $fieldUuid")
            if (field.isLabel) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "标签字段值走 /admv1/identities/tags: $fieldUuid")
            }
            val optionUuids = attributeRepository.listOptionsByFieldId(field.id!!)
                .mapNotNull { it.uuid }.toSet()
            when (field.valueType) {
                "select" -> {
                    if (value != null && value !is String) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "select 期望选项 uuid")
                    }
                    if (value is String && value !in optionUuids) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "未知选项: $value")
                    }
                }
                "multiselect" -> {
                    if (value != null && value !is List<*>) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "multiselect 期望选项 uuid 列表")
                    }
                    if (value is List<*> && value.any { it !in optionUuids }) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "未知选项: $value")
                    }
                }
                "number" -> {
                    if (value != null && value !is Number && (value as? String)?.toBigDecimal() == null) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "number 期望数字")
                    }
                }
                "date" -> {
                    if (value != null && value is String && !value.matches(ISO_DATE)) {
                        throwError(ErrorCodeEnum.VALIDATION_ERROR, "date 期望 yyyy-MM-dd")
                    }
                }
                else -> Unit    // text：字符串原样
            }
        }
        val current = values(tenantId, spaceId, identityId).toMutableMap()
        values.forEach { (fieldUuid, value) ->
            if (value == null || (value is List<*> && value.isEmpty())) {
                current.remove(fieldUuid)
            } else {
                current[fieldUuid] = value
            }
        }
        valueRepository.upsert(tenantId, spaceId, identityId, objectMapper.writeValueAsString(current))
    }

    data class IdentityFieldView(
        val uuid: String,
        val name: String,
        val category: String,
        val valueType: String,
        val options: List<IdentityOptionView>,
    )

    data class IdentityOptionView(val uuid: String, val label: String)

    companion object {
        private val ISO_DATE = Regex("""^\d{4}-\d{2}-\d{2}$""")
    }
}
