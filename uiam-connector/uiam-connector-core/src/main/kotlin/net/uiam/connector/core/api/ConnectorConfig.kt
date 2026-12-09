package net.uiam.connector.core.api

/**
 * Connector 配置基类
 *
 * 各 Connector 实现提供具体的配置类（如 WechatConfig、WecomConfig）。
 * 反序列化时通过 ConnectorProvider.configClass 指定具体类型，
 * 不依赖 Jackson 多态解析。
 */
abstract class ConnectorConfig
