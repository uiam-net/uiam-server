package net.uiam.authn.domain.enums

/**
 * Token 交换类型枚举
 *
 * RFC 8693 OAuth 2.0 Token Exchange 定义的交换类型
 *
 * @author UIAM Team
 */
enum class TokenExchangeTypeEnum(val value: String) {
    /**
     * 模拟（Impersonation）
     * 服务完全代表用户操作，Token 中只包含用户身份
     */
    IMPERSONATION("impersonation"),

    /**
     * 委托（Delegation）
     * 服务代表用户操作，但 Token 中保留服务身份（act claim）
     */
    DELEGATION("delegation")
}
