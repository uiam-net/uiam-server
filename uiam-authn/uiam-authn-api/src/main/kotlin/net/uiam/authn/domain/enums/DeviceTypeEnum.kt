package net.uiam.authn.domain.enums
import com.fasterxml.jackson.annotation.JsonCreator
import com.fasterxml.jackson.annotation.JsonValue


/**
 * 设备类型枚举
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
enum class DeviceTypeEnum(val code: String, val description: String) {


    /**
     * iOS设备
     */
    IOS("ios", "iOS设备（iPhone、iPad）"),

    /**
     * Android设备
     */
    ANDROID("android", "Android设备"),

    /**
     * Web浏览器（桌面和移动浏览器）
     */
    WEB("web", "Web浏览器"),

    /**
     * 桌面应用
     */
    DESKTOP("desktop", "桌面应用");

    /** 出网 wire 值（REST 标准 R2 §六.5：枚举小写；@JsonValue 单一序列化出口） */
    @JsonValue
    fun wireValue(): String = code.lowercase()

    companion object {
    @JsonCreator(mode = JsonCreator.Mode.DELEGATING)
    @JvmStatic
    fun fromWire(value: String?): DeviceTypeEnum? {
        if (value.isNullOrBlank()) return null
        return entries.find { it.wireValue().equals(value, ignoreCase = true) }
            ?: entries.find { it.name.equals(value, ignoreCase = true) }
    }

        /**
         * 从代码解析设备类型
         */
        fun fromCode(code: String?): DeviceTypeEnum? {
            if (code.isNullOrBlank()) return WEB
            return entries.find { it.code == code }
        }

        /**
         * 从User-Agent字符串检测设备类型
         */
        fun detectFromUserAgent(userAgent: String?): DeviceTypeEnum {
            if (userAgent.isNullOrBlank()) return WEB

            return when {
                userAgent.contains("iPhone") || userAgent.contains("iPad") -> IOS
                userAgent.contains("Android") -> ANDROID
                userAgent.contains("Mobile") || userAgent.contains("Android") || userAgent.contains("iPhone") -> WEB
                else -> DESKTOP
            }
        }

        /**
         * 验证代码是否有效
         */
        fun isValidCode(code: String?): Boolean {
            return fromCode(code) != null
        }
    }

    /**
     * 是否为移动设备
     */
    fun isMobile(): Boolean {
        return this == IOS || this == ANDROID
    }

    /**
     * 是否为Web设备
     */
    fun isWeb(): Boolean {
        return this == WEB
    }
}
