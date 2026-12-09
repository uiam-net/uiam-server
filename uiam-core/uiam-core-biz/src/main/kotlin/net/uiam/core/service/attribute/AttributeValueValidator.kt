package net.uiam.core.service.attribute

import org.springframework.stereotype.Component
import net.uiam.metadata.attribute.domain.entity.AttributeEntity
import net.uiam.metadata.attribute.domain.enums.AttributeValueTypeEnum
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.metadata.attribute.repository.AttributeRepository
import java.math.BigDecimal
import java.time.LocalDate
import java.time.format.DateTimeParseException

/**
 * 扩展属性值校验与翻译闸门。
 *
 * 职责：
 * - [validateValue] 校验并归一单个值 → 存储形态（TEXT→String ≤2000 字符；NUMBER→BigDecimal，
 *   接受 Number 或数字字符串；DATE→严格 yyyy-MM-dd 字符串；SELECT→optionValue 字符串，
 *   请求传选项 uuid，服务端翻译；MULTISELECT→List&lt;optionValue&gt;，请求传选项 uuid 数组，
 *   去重保序翻译；LABEL 类别字段按 MULTISELECT 行为处理）。
 * - [buildDocument] 把外部请求（fieldUuid → 值）翻译成存储文档 `{f_<fieldId>: 存储值}`，
 *   并校验字段归属当前 space；null/空串/空数组的键进 removalTokens。
 *
 * 错误约定：
 * - 字段不存在/不属于当前 space → [ErrorCodeEnum.ATTRIBUTE_NOT_FOUND]
 * - 值不合法（类型/长度/格式/选项未知/LABEL 配置非法）→ [ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID]
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
@Component
class AttributeValueValidator(
    private val attributeRepository: AttributeRepository,
) {

    /**
     * 校验并归一单个值 → 存储形态。
     *
     * @param field 字段定义（含 valueType / category）
     * @param value 原始值（TEXT→String；NUMBER→Number 或数字字符串；DATE→yyyy-MM-dd 字符串；
     *        SELECT→选项 uuid；MULTISELECT→选项 uuid 数组）
     * @return 存储形态的归一值
     * @throws ProblemException ATTRIBUTE_VALUE_INVALID（值不合法或字段配置非法）
     */
    fun validateValue(field: AttributeEntity, value: Any?): Any {
        val valueType = AttributeValueTypeEnum.fromCode(field.valueType)
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID, "未知的字段值类型: ${field.valueType}")

        // LABEL 类别字段必须配置为 multi-select（标签本质是可多选的枚举集合），否则视为非法配置
        if (field.isLabel && valueType != AttributeValueTypeEnum.MULTISELECT) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "标签字段 [${field.fieldKey}] 的值类型必须为 multi-select",
            )
        }

        return when (valueType) {
            AttributeValueTypeEnum.TEXT -> validateText(field, value)
            AttributeValueTypeEnum.NUMBER -> validateNumber(field, value)
            AttributeValueTypeEnum.DATE -> validateDate(field, value)
            AttributeValueTypeEnum.SELECT -> validateSelect(field, value)
            AttributeValueTypeEnum.MULTISELECT -> validateMultiSelect(field, value)
        }
    }

    /**
     * 把外部请求（fieldUuid → 值，值可为 null=删除/单选 optionUuid 字符串/多选 optionUuid 数组）
     * 翻译成存储文档 `{f_<fieldId>: 存储值}`，并校验字段归属当前 space。
     *
     * null/空串/空数组的键进 [removalTokens]（返回值 second），其余经 [validateValue] 归一后进返回 map（first）。
     *
     * @throws ProblemException ATTRIBUTE_NOT_FOUND（字段不存在或不属于当前 space）/
     *                              ATTRIBUTE_VALUE_INVALID（值不合法）
     */
    fun buildDocument(spaceId: Long, values: Map<String, Any?>): Pair<Map<String, Any>, List<String>> {
        val document = mutableMapOf<String, Any>()
        val removalTokens = mutableListOf<String>()

        for ((fieldUuid, value) in values) {
            val field = attributeRepository.findByUuid(fieldUuid)
                ?.takeIf { it.spaceId == spaceId }
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性不存在: $fieldUuid")

            val fieldId = field.id
                ?: throwError(ErrorCodeEnum.ATTRIBUTE_NOT_FOUND, "扩展属性缺少 id: $fieldUuid")

            if (isRemovalValue(value)) {
                removalTokens.add(token(fieldId))
            } else {
                document[token(fieldId)] = validateValue(field, value)
            }
        }

        return document to removalTokens
    }

    // ================================ Per-type Validation ================================

    /** TEXT：必须 String，≤2000 字符。 */
    private fun validateText(field: AttributeEntity, value: Any?): String {
        if (value !is String) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的文本值类型不合法，必须为字符串",
                field.fieldKey,
            )
        }
        if (value.length > TEXT_MAX_LENGTH) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的文本值长度超限（%d > %d）",
                field.fieldKey,
                value.length,
                TEXT_MAX_LENGTH,
            )
        }
        return value
    }

    /** NUMBER：接受 Number 或数字字符串，归一 BigDecimal。 */
    private fun validateNumber(field: AttributeEntity, value: Any?): BigDecimal {
        val normalized = when (value) {
            is BigDecimal -> value
            is Number -> runCatching { BigDecimal(value.toString()) }.getOrNull()
            is String -> value.toBigDecimalOrNull()
            else -> null
        }
        return normalized ?: throwError(
            ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
            "字段 [%s] 的数字值不合法: %s",
            field.fieldKey,
            value,
        )
    }

    /** DATE：必须 String 且 LocalDate.parse 可过（严格 yyyy-MM-dd）。 */
    private fun validateDate(field: AttributeEntity, value: Any?): String {
        if (value !is String) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的日期值类型不合法，必须为 yyyy-MM-dd 字符串",
                field.fieldKey,
            )
        }
        val parsed = try {
            LocalDate.parse(value)
        } catch (_: DateTimeParseException) {
            null
        }
        return parsed?.toString() ?: throwError(
            ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
            "字段 [%s] 的日期值不合法，必须为 yyyy-MM-dd 格式: %s",
            field.fieldKey,
            value,
        )
    }

    /** SELECT：值为选项 uuid，翻译成 option_value（选项必须活行且属于该字段）。 */
    private fun validateSelect(field: AttributeEntity, value: Any?): String {
        if (value !is String) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的单选值类型不合法，必须为选项 uuid 字符串",
                field.fieldKey,
            )
        }
        return optionValuesByUuid(field)[value] ?: throwError(
            ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
            "字段 [%s] 的选项不存在: %s",
            field.fieldKey,
            value,
        )
    }

    /** MULTISELECT：值为选项 uuid 数组（去重保序），翻译成 option_value 数组。 */
    private fun validateMultiSelect(field: AttributeEntity, value: Any?): List<String> {
        if (value !is List<*>) {
            throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的多选值类型不合法，必须为选项 uuid 数组",
                field.fieldKey,
            )
        }
        val valuesByUuid = optionValuesByUuid(field)
        val translated = LinkedHashSet<String>()
        for (element in value) {
            if (element !is String) {
                throwError(
                    ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                    "字段 [%s] 的多选值包含非字符串元素: %s",
                    field.fieldKey,
                    element,
                )
            }
            val optionValue = valuesByUuid[element] ?: throwError(
                ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID,
                "字段 [%s] 的选项不存在: %s",
                field.fieldKey,
                element,
            )
            translated.add(optionValue)
        }
        return translated.toList()
    }

    // ================================ Private Helpers ================================

    /**
     * 拉取字段活行选项，构建 uuid → option_value 映射。
     * （[AttributeRepository.listOptionsByFieldId] 恒带 deleted_at is null，只返回活行）
     */
    private fun optionValuesByUuid(field: AttributeEntity): Map<String, String> {
        val fieldId = field.id
            ?: throwError(ErrorCodeEnum.ATTRIBUTE_VALUE_INVALID, "字段 [%s] 缺少 id，无法翻译选项", field.fieldKey)
        return attributeRepository.listOptionsByFieldId(fieldId)
            .filter { !it.uuid.isNullOrBlank() && !it.optionValue.isNullOrBlank() }
            .associateBy({ it.uuid!! }, { it.optionValue!! })
    }

    /** null / 空串 / 空数组 视为“删除该字段值”。 */
    private fun isRemovalValue(value: Any?): Boolean {
        return value == null || value == "" || (value is List<*> && value.isEmpty())
    }

    companion object {
        /** TEXT 存储长度上限（与 identity_custom_fields 值存储约定一致）。 */
        const val TEXT_MAX_LENGTH = 2000

        /** 字段 id → 存储 token：`f_<fieldId>`。 */
        fun token(fieldId: Long): String = "f_$fieldId"

        /** 是否是合法存储 token（^f_\d+$）。 */
        fun isToken(s: String): Boolean = TOKEN_REGEX.matches(s)

        private val TOKEN_REGEX = Regex("^f_\\d+$")
    }
}
