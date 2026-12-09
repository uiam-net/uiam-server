package net.uiam.protocol.header.provider

import net.uiam.protocol.config.AbstractProtocolConfig
import net.uiam.protocol.enums.ProtocolTypeEnum
import net.uiam.protocol.provider.AbstractProtocolProvider
import org.springframework.security.core.Authentication

/**
 * Header 协议的协议配置（模块自洽用，不进 Spring 容器）
 *
 * Header 是 OIDC IdP 的消费形态，不注册新 protocol type，因此 protocolType 复用 OIDC；
 * enabled=false 表达"Header 不是可注册的独立协议"。
 */
class HeaderProtocolConfig : AbstractProtocolConfig(
    protocolType = ProtocolTypeEnum.OIDC,
    enabled = false,
    name = "Header (oauth2-proxy)",
    basePath = "/v1/header"
)

/**
 * Header 协议提供者（模块自洽用，app-protocol-adapter task-7 硬裁定）
 *
 * ⚠️ 不得标注 @Component / 不得注册为 @Bean：[net.uiam.protocol.service.ProtocolRegistry]
 * 按 getProtocolTypeEnum() 覆盖式收集 provider，本类 enum 为 OIDC，一旦入容器被收集，
 * 会覆盖 OidcProtocolProvider 导致 OIDC 全挂。本类仅满足模块自洽（provider 抽象的完整实现），
 * supports 恒 false、initialize/destroy 空实现，由直接实例化的单测证明。
 */
class HeaderProtocolProvider : AbstractProtocolProvider(HeaderProtocolConfig()) {

    /**
     * Header 形态不参与认证请求分发：Bearer 自校验在 HeaderUserinfoController 内完成
     */
    override fun supports(authentication: Authentication): Boolean = false

    /**
     * 无初始化资源
     */
    override fun initialize() {
        // 空实现：Header 形态不注册、不初始化任何资源
    }

    /**
     * 无销毁资源
     */
    override fun destroy() {
        // 空实现：Header 形态不持有任何需要释放的资源
    }
}
