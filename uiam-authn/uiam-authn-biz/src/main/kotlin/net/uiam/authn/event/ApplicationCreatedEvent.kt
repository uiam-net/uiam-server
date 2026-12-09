package net.uiam.authn.event

/**
 * 应用创建事件
 *
 * 当应用创建成功后发布此事件，触发密钥对生成
 *
 * @author UIAM Team
 * @since 2026-03-30
 */
data class ApplicationCreatedEvent(
    val applicationId: String
)
