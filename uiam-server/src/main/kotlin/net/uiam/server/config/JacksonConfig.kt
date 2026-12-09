package net.uiam.server.config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import tools.jackson.databind.ObjectMapper
import tools.jackson.databind.json.JsonMapper

/**
 * 共享内部 ObjectMapper Bean（Jackson 3 / tools.jackson）。
 *
 * 项目禁用 Jackson 2：此前这里的 Jackson 2 实例已删除。本 bean 服务于
 * MCP 服务、审计切面、Webhook 事件监听、租户开通等**内部序列化**组件的
 * 按类型注入——保持普通配置（无 SNAKE_CASE 策略），与原 Jackson 2 实例
 * 语义一致，webhook/审计载荷命名不变。
 *
 * HTTP 线上序列化不受本 bean 影响：Boot 4 的消息转换器按具体类型
 * `JsonMapper` 无 qualifier 注入，候选里唯一的 @Primary 是自动配置的
 * `jacksonJsonMapper`（SNAKE_CASE，见 application.yml），因此本 bean
 * **不能标 @Primary**（实例类型同为 JsonMapper，标了会跟它冲突/抢占）。
 *
 * 注意：内部消费方必须 `@Qualifier("internalJsonMapper")` 按名注入；
 * 裸按类型注入 `ObjectMapper` 会静默命中 SNAKE_CASE 的 jacksonJsonMapper。
 * 现有三处以上：TenantProvisioningService、core/AuthnWebhookEventListener、
 * audit 切面与监听器、AuditSubjectResolver、McpServerController。
 *
 * Kotlin 模块经 ServiceLoader 由 findAndAddModules 注册；java.time 为
 * Jackson 3 内建支持。
 *
 * @author UIAM Team
 * @since 2026-08-28 / 2026-09-09 Jackson 3 迁移
 */
@Configuration
class JacksonConfig {

    @Bean
    fun internalJsonMapper(): ObjectMapper = JsonMapper.builder().findAndAddModules().build()
}
