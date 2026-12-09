package net.uiam.core.context

import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.stereotype.Component
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import java.security.Principal

/**
 * UIAM 用户上下文
 *
 * 存储当前请求的上下文信息：
 * - 租户 ID (tenantId)
 * - 租户代码 (tenantCode)
 * - 用户 ID (userId)
 * - 用户名 (username)
 * - 访问令牌 (token)
 * - 空间 ID (spaceId)
 * - 自定义属性
 *
 * @author UIAM Team
 */
@Component
data class UserContext(
    var tenantId: Long? = null,
    var tenantCode: String = "",
    var userId: Long? = null,
    var username: String = "",
    var token: String = "",
    var spaceId: Long? = null,
    var authentication: Principal? = null,
    val attributes: MutableMap<String, Any> = mutableMapOf()
) {
    companion object {
        private val CONTEXT = ThreadLocal<UserContext>()

        fun set(context: UserContext) {
            CONTEXT.set(context)
        }

        fun get(): UserContext {
            return CONTEXT.get() ?: UserContext()
        }

        fun clear() {
            CONTEXT.remove()
        }

        fun populateFromSecurityContext() {
            val auth = SecurityContextHolder.getContext().authentication

            if (auth?.principal is UserContext) {
                val current = CONTEXT.get() ?: UserContext()
                current.userId = (auth.principal as UserContext).userId
                current.username = (auth.principal as UserContext).username
                current.tenantId = (auth.principal as UserContext).tenantId
                current.tenantCode = (auth.principal as UserContext).tenantCode
                current.spaceId = (auth.principal as UserContext).spaceId
                current.token = (auth.principal as UserContext).token
                current.authentication = auth
                CONTEXT.set(current)
            } else if (auth?.principal is Principal) {
                val current = CONTEXT.get() ?: UserContext()
                current.userId = auth.name.toLongOrNull()
                current.username = auth.name
                current.authentication = auth
                CONTEXT.set(current)
            }
        }

        /**
         * 缺当前用户 ID 抛 ProblemException（code=`authentication_failed`，401）。
         */
        fun requireUserId(): Long {
            return get().userId ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "用户未认证")
        }

        /**
         * username 为非空 String（默认空串），此守卫分支当前不可达（行为保持不变）；
         * 保留统一错误契约形态（code=`authentication_failed`）。
         */
        fun requireUsername(): String {
            return get().username ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "用户未认证")
        }

        /**
         * 缺租户上下文抛 ProblemException（code=`tenant_context_required`，401）。
         */
        fun requireTenantId(): Long {
            return get().tenantId ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "租户上下文缺失")
        }

        /**
         * tenantCode 为非空 String（默认空串），此守卫分支当前不可达（行为保持不变）；
         * 保留统一错误契约形态（code=`tenant_context_required`）。
         */
        fun requireTenantCode(): String {
            return get().tenantCode ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "租户上下文缺失")
        }

        /**
         * token 为非空 String（默认空串），此守卫分支当前不可达（行为保持不变）；
         * 保留统一错误契约形态（code=`authentication_failed`）。
         */
        fun requireToken(): String {
            return get().token ?: throwError(ErrorCodeEnum.AUTHENTICATION_FAILED, "登录凭证缺失")
        }

        fun isAuthenticated(): Boolean {
            return get().userId != null
        }

        fun setAttribute(key: String, value: Any?) {
            val current = get()
            if (value != null) {
                current.attributes[key] = value
            } else {
                current.attributes.remove(key)
            }
        }

        fun <T : Any> getAttribute(clazz: Class<T>, key: String): T? {
            @Suppress("UNCHECKED_CAST")
            return get().attributes[key] as? T
        }
    }
}
