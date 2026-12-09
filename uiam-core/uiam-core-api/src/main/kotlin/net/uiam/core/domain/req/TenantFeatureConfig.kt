package net.uiam.core.domain.req

import net.uiam.core.domain.enums.TenantModeEnum
import com.fasterxml.jackson.annotation.JsonProperty

/**
 * 租户功能配置
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class TenantFeatureConfig(

    /** 是否启用组织架构（仅EIAM有效） */
    @field:JsonProperty("enable_organization")
    val enableOrganization: Boolean? = false,

    /** 是否启用权限管理 */
    @field:JsonProperty("enable_permission")
    val enablePermission: Boolean? = true,

    /** 是否启用用户自助注册（仅CIAM有效） */
    @field:JsonProperty("enable_self_registration")
    val enableSelfRegistration: Boolean? = false,

    /** 是否启用社交登录（仅CIAM有效） */
    @field:JsonProperty("enable_social_login")
    val enableSocialLogin: Boolean? = false
) {

    /**
     * 验证功能配置是否与模式兼容
     *
     * @param mode 租户模式
     * @return true 如果配置有效
     */
    fun validate(mode: TenantModeEnum): Boolean {
        when (mode) {
            TenantModeEnum.EIAM -> {
                // EIAM模式：不允许自助注册和社交登录
                if (enableSelfRegistration == true) return false
                if (enableSocialLogin == true) return false
            }

            TenantModeEnum.CIAM -> {
                // CIAM模式：不允许启用组织架构
                if (enableOrganization == true) return false
            }
        }
        return true
    }

    companion object {
        /**
         * 创建EIAM模式的默认配置
         */
        fun eiamDefault(): TenantFeatureConfig {
            return TenantFeatureConfig(
                enableOrganization = true,
                enablePermission = true,
                enableSelfRegistration = false,
                enableSocialLogin = false
            )
        }

        /**
         * 创建CIAM模式的默认配置
         */
        fun ciamDefault(): TenantFeatureConfig {
            return TenantFeatureConfig(
                enableOrganization = false,
                enablePermission = false,
                enableSelfRegistration = true,
                enableSocialLogin = true
            )
        }
    }
}
