package net.uiam.protocol.provider

import net.uiam.protocol.config.IProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.model.AuthenticationContext
import net.uiam.protocol.model.AuthenticationResult
import org.springframework.security.core.Authentication

/**
 * 协议提供者接口
 *
 * 定义协议处理的核心能力，每种协议需要实现此接口
 *
 * @author UIAM Team
 */
interface IProtocolProvider {

    /**
     * 获取协议类型
     */
    fun getProtocolTypeEnum(): ProtocolTypeEnum

    /**
     * 获取协议配置
     */
    fun getConfig(): IProtocolConfig

    /**
     * 是否支持该认证请求
     */
    fun supports(authentication: Authentication): Boolean

    /**
     * 处理认证请求
     */
    fun authenticate(context: AuthenticationContext): AuthenticationResult

    /**
     * 处理令牌请求
     */
    fun token(context: AuthenticationContext): AuthenticationResult

    /**
     * 验证令牌
     */
    fun validateToken(token: String): AuthenticationResult

    /**
     * 处理用户信息请求
     */
    fun userInfo(token: String): AuthenticationResult

    /**
     * 处理登出请求
     */
    fun logout(context: AuthenticationContext): AuthenticationResult

    /**
     * 初始化协议
     */
    fun initialize()

    /**
     * 销毁协议资源
     */
    fun destroy()
}

/**
 * 协议提供者基础实现
 */
abstract class AbstractProtocolProvider(
    private val config: IProtocolConfig
) : IProtocolProvider {

    override fun getProtocolTypeEnum(): ProtocolTypeEnum = config.getProtocolTypeEnum()

    override fun getConfig(): IProtocolConfig = config

    override fun authenticate(context: AuthenticationContext): AuthenticationResult {
        throw UnsupportedOperationException("Authenticate not supported by this protocol")
    }

    override fun token(context: AuthenticationContext): AuthenticationResult {
        throw UnsupportedOperationException("Token not supported by this protocol")
    }

    override fun validateToken(token: String): AuthenticationResult {
        throw UnsupportedOperationException("Validate token not supported by this protocol")
    }

    override fun userInfo(token: String): AuthenticationResult {
        throw UnsupportedOperationException("User info not supported by this protocol")
    }

    override fun logout(context: AuthenticationContext): AuthenticationResult {
        throw UnsupportedOperationException("Logout not supported by this protocol")
    }

    override fun initialize() {
        // 默认空实现，子类可覆盖
    }

    override fun destroy() {
        // 默认空实现，子类可覆盖
    }
}
