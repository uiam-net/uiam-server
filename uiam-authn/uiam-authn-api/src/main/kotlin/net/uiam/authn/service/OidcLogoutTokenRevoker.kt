package net.uiam.authn.service

/**
 * 006：end_session 成功后的 token 撤销端口。
 *
 * protocol-oidc 不依赖 authn-biz——经 authn-api 解耦；实现复用 /v1/logout 的撤销语义
 * （jti 黑名单 + refresh 链失效），保证 OP 会话登出后下游 JWT 最迟黑名单 TTL 内失效。
 */
interface OidcLogoutTokenRevoker {

    /** 撤销一条 access token（decode → jti 黑名单 → authorization invalidated）。 */
    fun revoke(rawAccessToken: String)

    companion object {
        /** 无 authn-biz 装配的环境（如独立协议模块测试）下的空实现。 */
        val NOOP: OidcLogoutTokenRevoker = object : OidcLogoutTokenRevoker {
            override fun revoke(rawAccessToken: String) = Unit
        }
    }
}
