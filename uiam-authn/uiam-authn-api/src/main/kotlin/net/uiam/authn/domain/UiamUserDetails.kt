package net.uiam.authn.domain

import org.springframework.security.core.userdetails.UserDetails

/**
 * UIAM 扩展用户详情接口。
 *
 * 为跨模块协议代码提供稳定字段访问，避免依赖运行时反射。
 */
interface UiamUserDetails : UserDetails {
    val userId: String
    val tenantId: String?
    val tenantCode: String
    val spaceId: String?

    /**
     * 身份自然键：手机号（integration-scenarios 014）。
     * 外部资源方 LoginUserContext / 切换企业接口的查询锚点；
     * 无手机号的账号为 null，token 不发该 claim。默认 null 兼容既有实现。
     */
    val phone: String? get() = null

    /** 身份自然键：邮箱（同上）；无则 null。默认 null 兼容既有实现 */
    val email: String? get() = null
}
