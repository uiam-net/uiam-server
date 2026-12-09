package net.uiam.server

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Test
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.Configuration
import net.uiam.core.config.EmbeddedModeProperties

/**
 * 嵌入式模式配置的容器级装配测试（fail-closed 启动守卫）。
 *
 * 单测覆盖 [EmbeddedModeProperties.validateOrThrow] 的校验规则本身；本测试补容器面：
 * 证明 `@PostConstruct init()` 在属性绑定之后由容器真实回调——enabled=true 且密钥
 * 缺失/弱强度时上下文拒绝启动（IllegalStateException 根因），enabled=false 时按
 * 代码默认值装配（存量部署零变化）。
 */
class EmbeddedModePropertiesStartupWiringTest {

    /** 与 UiamServerApplication 相同的注册方式（@EnableConfigurationProperties） */
    @Configuration
    @EnableConfigurationProperties(EmbeddedModeProperties::class)
    class PropsConfig

    private val runner = ApplicationContextRunner().withUserConfiguration(PropsConfig::class.java)

    @Test
    fun `default context starts with disabled mode and code defaults`() {
        runner.run { context ->
            assertThat(context).hasNotFailed()
            val props = context.getBean(EmbeddedModeProperties::class.java)
            assertThat(props.enabled).isFalse()
            assertThat(props.tenantCode).isEqualTo("default")
            assertThat(props.tenantName).isEqualTo("Default Workspace")
            assertThat(props.adminUsername).isEqualTo("admin")
            assertThat(props.adminPassword).isEmpty()
            assertThat(props.brokerClientId).isEmpty()
            assertThat(props.brokerClientSecret).isEmpty()
            assertThat(props.allowedAudiences).containsExactly("uiam-embedded")
            assertThat(props.webhookUrl).isNull()
            assertThat(props.webhookSecret).isNull()
            assertThat(props.loginClientId()).isEqualTo("default-login-client")
        }
    }

    @Test
    fun `enabled mode with missing secrets fails context startup`() {
        runner.withPropertyValues("uiam.embedded.enabled=true").run { context ->
            assertThat(context).hasFailed()
            // @PostConstruct init() 在绑定后回调，抛 IllegalStateException（check 的类型）
            assertThat(context.startupFailure)
                .hasRootCauseInstanceOf(IllegalStateException::class.java)
                .hasStackTraceContaining("uiam.embedded.admin-password length must be 8..100")
        }
    }

    @Test
    fun `enabled mode with valid config starts and binds relaxed kebab-case values`() {
        runner.withPropertyValues(
            "uiam.embedded.enabled=true",
            "uiam.embedded.tenant-code=default",
            "uiam.embedded.admin-password=ChangeMe123!",
            "uiam.embedded.broker-client-id=lexcorp-embedded",
            "uiam.embedded.broker-client-secret=${"x".repeat(32)}",
            "uiam.embedded.webhook-url=http://saas:3000/api/v1/webhooks/uiam",
            "uiam.embedded.webhook-secret=${"w".repeat(32)}"
        ).run { context ->
            assertThat(context).hasNotFailed()
            val props = context.getBean(EmbeddedModeProperties::class.java)
            assertThat(props.enabled).isTrue()
            assertThat(props.tenantCode).isEqualTo("default")
            assertThat(props.adminPassword).isEqualTo("ChangeMe123!")
            assertThat(props.brokerClientId).isEqualTo("lexcorp-embedded")
            assertThat(props.brokerClientSecret).isEqualTo("x".repeat(32))
            assertThat(props.webhookUrl).isEqualTo("http://saas:3000/api/v1/webhooks/uiam")
            assertThat(props.webhookSecret).isEqualTo("w".repeat(32))
            assertThat(props.loginClientId()).isEqualTo("default-login-client")
        }
    }
}
