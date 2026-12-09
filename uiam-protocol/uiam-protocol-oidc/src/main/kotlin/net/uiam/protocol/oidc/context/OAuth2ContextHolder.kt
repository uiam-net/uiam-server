package net.uiam.protocol.oidc.context

/**
 * OAuth2 上下文持有者
 *
 * 用于在 Token 生成过程中传递 client_id 等上下文信息
 *
 * @author UIAM Team
 */
object OAuth2ContextHolder {

    private val context = ThreadLocal<OAuth2Context>()

    /**
     * 设置当前请求的 OAuth2 上下文
     */
    fun setContext(clientId: String) {
        context.set(OAuth2Context(clientId))
    }

    /**
     * 获取当前请求的 client_id
     */
    fun getClientId(): String? {
        return context.get()?.clientId
    }

    /**
     * 清除上下文
     */
    fun clearContext() {
        context.remove()
    }

    /**
     * OAuth2 上下文数据类
     */
    data class OAuth2Context(
        val clientId: String
    )
}
