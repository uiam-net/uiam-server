package net.uiam.gateway.api

/** 网关适配器能力位。v1 仅 ROUTE_PLUGIN_CONFIG 有实现；其余为演进预留。 */
enum class GatewayCapability {
    /** 路由级插件配置生成（边缘认证 + 外部授权）。 */
    ROUTE_PLUGIN_CONFIG,
    /** MCP 托管 / marketplace 配置生成。 */
    MCP_HOSTING_CONFIG,
    /** 把策略推送到网关管理面（GW-2）。 */
    POLICY_PUSH,
    /** 吊销/CAEP 事件订阅通道（GW-2）。 */
    EVENT_SUBSCRIPTION,
}

/**
 * 网关适配器 SPI（v1：配置产物生成）。
 *
 * 实现约定：
 * - [id] 全局唯一（小写短名），用作 API 路径段与注册键；
 * - [generateConfig] 必须是纯函数：确定性输出、无 IO、无外呼、不落库；
 * - 演进纪律：只增不改——新能力走新能力位/新接口（如未来的 PolicyPublisher），
 *   不得给既有方法改签名（社区适配器按本契约编译）。
 */
interface GatewayAdapter {
    val id: String
    val displayName: String
    val version: String
    fun capabilities(): Set<GatewayCapability>
    fun generateConfig(input: GatewayConfigInput): GatewayConfigResult
}
