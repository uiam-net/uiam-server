package net.uiam.core.domain.req

import net.uiam.core.domain.enums.TenantModeEnum
import com.fasterxml.jackson.annotation.JsonProperty
import jakarta.validation.constraints.NotNull

/**
 * 空间模式切换请求
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class SpaceModeSwitchReq(

    /** 目标模式 */
    @field:NotNull(message = "目标模式不能为空")
    @field:JsonProperty("mode")
    val mode: String?,

    /** 功能配置 */
    @field:JsonProperty("features")
    val features: TenantFeatureConfig?
) {

    /**
     * 获取租户模式枚举
     */
    fun getModeEnum(): TenantModeEnum? {
        return TenantModeEnum.fromCode(mode)
    }

    /**
     * 验证请求是否有效
     */
    fun validate(): Boolean {
        val modeEnum = getModeEnum()
        if (modeEnum == null) {
            return false
        }

        // 验证功能配置是否与模式兼容
        return features?.validate(modeEnum) ?: true
    }
}
