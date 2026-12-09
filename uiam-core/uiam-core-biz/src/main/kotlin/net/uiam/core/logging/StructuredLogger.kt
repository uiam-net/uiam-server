package net.uiam.core.logging

import org.slf4j.Logger
import org.slf4j.LoggerFactory
import org.slf4j.MDC

/**
 * 结构化日志工具
 *
 * 提供带上下文的结构化日志记录能力
 *
 * @author UIAM Team
 */
object StructuredLogger {

    /**
     * MDC 上下文 Key
     */
    object MdcKeys {
        const val TRACE_ID = "traceId"
        const val USER_ID = "userId"
        const val USERNAME = "username"
        const val TENANT_CODE = "tenantCode"
        const val REQUEST_URI = "requestUri"
        const val CLIENT_IP = "clientIp"
    }

    /**
     * 设置 MDC 上下文
     *
     * traceId 同时写 "requestId" 别名键：unilibs-rest 错误出口（problem+json 的
     * trace_id / X-Trace-Id）按家族约定从该键读取。
     */
    fun setContext(
        traceId: String? = null,
        userId: String? = null,
        username: String? = null,
        tenantCode: String? = null,
        requestUri: String? = null,
        clientIp: String? = null
    ) {
        traceId?.let {
            MDC.put(MdcKeys.TRACE_ID, it)
            MDC.put("requestId", it)
        }
        userId?.let { MDC.put(MdcKeys.USER_ID, it) }
        username?.let { MDC.put(MdcKeys.USERNAME, it) }
        tenantCode?.let { MDC.put(MdcKeys.TENANT_CODE, it) }
        requestUri?.let { MDC.put(MdcKeys.REQUEST_URI, it) }
        clientIp?.let { MDC.put(MdcKeys.CLIENT_IP, it) }
    }

    /**
     * 清除 MDC 上下文
     */
    fun clearContext() {
        MDC.clear()
    }

    /**
     * 获取当前 TraceId
     */
    fun getTraceId(): String? = MDC.get(MdcKeys.TRACE_ID)

    /**
     * 在指定上下文中执行代码块
     */
    inline fun <T> withContext(
        traceId: String? = null,
        userId: String? = null,
        username: String? = null,
        tenantCode: String? = null,
        block: () -> T
    ): T {
        val previousTraceId = MDC.get(MdcKeys.TRACE_ID)
        val previousUserId = MDC.get(MdcKeys.USER_ID)
        val previousUsername = MDC.get(MdcKeys.USERNAME)
        val previousTenantCode = MDC.get(MdcKeys.TENANT_CODE)

        try {
            setContext(traceId, userId, username, tenantCode)
            return block()
        } finally {
            // 恢复之前的上下文
            previousTraceId?.let { MDC.put(MdcKeys.TRACE_ID, it) } ?: MDC.remove(MdcKeys.TRACE_ID)
            previousUserId?.let { MDC.put(MdcKeys.USER_ID, it) } ?: MDC.remove(MdcKeys.USER_ID)
            previousUsername?.let { MDC.put(MdcKeys.USERNAME, it) } ?: MDC.remove(MdcKeys.USERNAME)
            previousTenantCode?.let { MDC.put(MdcKeys.TENANT_CODE, it) } ?: MDC.remove(MdcKeys.TENANT_CODE)
        }
    }
}

/**
 * 日志扩展函数
 */
inline fun <reified T> T.logger(): Logger = LoggerFactory.getLogger(T::class.java)

/**
 * 带上下文的日志记录
 */
class ContextualLogger(private val logger: Logger) {

    fun info(message: String, vararg args: Any?) {
        logger.info(message, *args)
    }

    fun debug(message: String, vararg args: Any?) {
        logger.debug(message, *args)
    }

    fun warn(message: String, vararg args: Any?) {
        logger.warn(message, *args)
    }

    fun error(message: String, vararg args: Any?) {
        logger.error(message, *args)
    }

    fun error(message: String, throwable: Throwable) {
        logger.error(message, throwable)
    }

    /**
     * 记录业务操作日志
     */
    fun logOperation(
        operation: String,
        targetType: String? = null,
        targetId: Any? = null,
        result: String = "success",
        details: Map<String, Any?> = emptyMap()
    ) {
        val logMessage = buildString {
            append("operation=$operation")
            targetType?.let { append(", targetType=$it") }
            targetId?.let { append(", targetId=$it") }
            append(", result=$result")
            if (details.isNotEmpty()) {
                append(", details=$details")
            }
        }
        logger.info(logMessage)
    }

    /**
     * 记录安全事件日志
     */
    fun logSecurityEvent(
        event: String,
        userId: Long? = null,
        username: String? = null,
        clientIp: String? = null,
        success: Boolean = true,
        reason: String? = null
    ) {
        val logMessage = buildString {
            append("securityEvent=$event")
            userId?.let { append(", userId=$it") }
            username?.let { append(", username=$it") }
            clientIp?.let { append(", clientIp=$it") }
            append(", success=$success")
            reason?.let { append(", reason=$it") }
        }
        if (success) {
            logger.info(logMessage)
        } else {
            logger.warn(logMessage)
        }
    }
}
