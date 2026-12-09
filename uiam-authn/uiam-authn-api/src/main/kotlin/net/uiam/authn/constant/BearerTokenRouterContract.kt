package net.uiam.authn.constant

/**
 * Bearer Token 前缀路由契约（authn-biz [net.uiam.authn.filter.BearerTokenRouterFilter]
 * 写入 request attribute，authn-biz JwtAuthenticationFilter 跳过解析，协议模块
 * `/oidc/register` 端点读取原文做注册令牌校验——常量落 authn-api 供跨模块引用）
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
object BearerTokenRouterContract {
    const val ATTR_TOKEN_TYPE = "UIAM_TOKEN_TYPE"
    const val ATTR_RAW_TOKEN = "UIAM_RAW_TOKEN"
    const val TOKEN_TYPE_JWT = "JWT"
    const val TOKEN_TYPE_API_KEY = "API_KEY"

    /** RFC 7591 注册令牌（rt- 前缀，S091）：非 JWT、非 API Key，由 DCR 端点自行校验 */
    const val TOKEN_TYPE_REGISTRATION = "REGISTRATION_TOKEN"
}
