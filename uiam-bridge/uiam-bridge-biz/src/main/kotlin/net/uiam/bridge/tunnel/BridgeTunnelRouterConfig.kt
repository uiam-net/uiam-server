package net.uiam.bridge.tunnel

import org.redisson.api.RedissonClient
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import java.util.UUID

/**
 * 隧道路由器装配（legacy ERP sidecar bridge）——独立于 [BridgeTunnelConfig] 的 @Configuration。
 *
 * 与 WS 注册配置分家的硬理由（Task 12 E2E 首跑实证的构造环）：
 * `bridgeTunnelHub`（构造器要 router）→ `bridgeTunnelRouter` @Bean → **所在配置类实例** →
 * 构造器参数 `handler` → `bridgeTunnelWebSocketHandler` → `bridgeTunnelHub`（创建中）。
 * ObjectProvider 只延迟了 Hub 的解析，挡不住「@Bean 方法所在配置类实例」被构造器参数
 * （handler）拉上环；把 router（与 nodeId）挪到无构造依赖的配置类后环即断开：
 * hub → router（独立配置，即刻可建）→ hub 完成 → handler → WS 注册配置。
 *
 * 路由器 bean 从 `ObjectProvider<RedissonClient>` 推导（语义与原 BridgeTunnelConfig 一致）：
 * 多节点部署有 Redisson（unilibs-redis-spring-boot-starter 的 RedissonAutoConfiguration，需
 * `RedisConnectionFactory` bean）→ [RedissonBridgeTunnelRouter]；单实例/无 Redis
 * → [LocalBridgeTunnelRouter]。单元测试无 RedissonClient bean，走本地路由。
 * 路由器的本地投递出口延迟解析 Hub（`ObjectProvider` 规避构造环）。
 *
 * 节点 id（进程启动随机，多节点路由的收件箱地址）**不是 bean**：[newBridgeTunnelNodeId] 在
 * @Bean 工厂方法内直接构造、以构造器实参交给路由器。曾注册成 `String` @Bean（Task 16
 * 回归根因 1）——Spring 按类型把该 bean 注入每个带默认值的 Kotlin 构造参数
 * （`MfaProperties.totpAlgorithm` 被注入成 `"uiam-bridge-…"`，TOTP activate 全量 500），
 * 标量类型一律不得注册成 bean（见 NoScalarBeanSourceGuardTest）。
 *
 * @author UIAM Team
 */
@Configuration
open class BridgeTunnelRouterConfig {

    @Bean
    open fun bridgeTunnelRouter(
        redissonClientProvider: ObjectProvider<RedissonClient>,
        hubProvider: ObjectProvider<BridgeTunnelHub>,
    ): BridgeTunnelRouter {
        val nodeId = newBridgeTunnelNodeId()
        val sink = BridgeTunnelEnvelopeSink { envelope -> hubProvider.ifAvailable?.accept(envelope) }
        return redissonClientProvider.ifAvailable
            ?.let { RedissonBridgeTunnelRouter(it, nodeId, sink) }
            ?: LocalBridgeTunnelRouter(nodeId, sink)
    }
}

/** 隧道节点 id：`uiam-bridge-` + 8 位十六进制（进程启动随机，不设配置键，不是 Spring bean） */
internal fun newBridgeTunnelNodeId(): String = "uiam-bridge-" + UUID.randomUUID().toString().substring(0, 8)
