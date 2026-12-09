package net.uiam.metadata.taxonomy.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 分类树命名空间枚举
 *
 * @description
 * 统一树引擎按 taxonomy 参数化承接各业务分类树。
 * 新增成员流程：加枚举值 + （如有附属删除语义）注册 [net.uiam.metadata.taxonomy.service.MetadataTaxonomyPolicy] bean。
 *
 * @author UIAM Team
 * @since 2026-08-28
 */
enum class MetadataTaxonomyEnum(val code: String) {

    /** 字典词条（承接旧字典域角色，空间级） */
    DICT("dict"),

    /** 身份标签（分层存储宪法 2026-10-14：identity 契约的词条树命名空间；组=group/叶=tag） */
    IDENTITY_TAG("identity_tag");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): MetadataTaxonomyEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析枚举（null 容忍、大小写不敏感）
         */
        fun fromCode(code: String?): MetadataTaxonomyEnum? =
            entries.firstOrNull { it.code == code?.lowercase() }
    }
}
