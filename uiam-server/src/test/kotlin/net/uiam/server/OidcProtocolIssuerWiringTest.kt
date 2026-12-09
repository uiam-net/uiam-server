package net.uiam.server

import org.assertj.core.api.Assertions.assertThat
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.boot.test.context.ConfigDataApplicationContextInitializer
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.Configuration
import net.uiam.protocol.oidc.config.OidcProtocolProperties

/**
 * OIDC 协议插件 issuer 与 OAUTH2_ISSUER_URL 对齐的容器级装配测试。
 *
 * 背景：`OidcProtocolProperties`（prefix `uiam.protocol.oidc`）的 issuer-url 原先在
 * `application.yml` 中无映射，始终落在代码默认值 `http://localhost:8081`——
 * 部署侧设置 `OAUTH2_ISSUER_URL` 后授权服务器 issuer（uiam.oauth2.issuer-url）
 * 与协议插件 issuer 各说各话。
 *
 * 本测试通过 [ConfigDataApplicationContextInitializer] 加载真实 classpath 的
 * `application.yml`（不重新声明映射关系），按 placeholder 链三种情形钉住行为：
 * 1. 两个 env 都未设置 → 默认 `http://localhost:8081`（本地默认运行零回归）；
 * 2. 仅设置 `OAUTH2_ISSUER_URL` → 协议 issuer 与之对齐；
 * 3. `UIAM_PROTOCOL_OIDC_ISSUER_URL` 显式设置时优先（逃生舱）。
 */
class OidcProtocolIssuerWiringTest {

    /** 与 OidcProtocolAutoConfiguration 相同的注册方式（@EnableConfigurationProperties） */
    @Configuration
    @EnableConfigurationProperties(OidcProtocolProperties::class)
    class PropsConfig

    private val runner = ApplicationContextRunner()
        .withUserConfiguration(PropsConfig::class.java)
        .withInitializer(ConfigDataApplicationContextInitializer())

    @Test
    fun `nothing set - protocol issuer falls back to localhost default`() {
        assumeTrue(
            System.getenv("OAUTH2_ISSUER_URL") == null &&
                System.getenv("UIAM_PROTOCOL_OIDC_ISSUER_URL") == null,
            "机器环境变量污染了 placeholder 默认值链，本用例只在干净环境跑"
        )
        runner.run { context ->
            assertThat(context).hasNotFailed()
            assertThat(context.getBean(OidcProtocolProperties::class.java).issuerUrl)
                .isEqualTo("http://localhost:8081")
        }
    }

    @Test
    fun `only OAUTH2_ISSUER_URL set - protocol issuer aligns with it`() {
        runner.withPropertyValues("OAUTH2_ISSUER_URL=http://uiam:8081").run { context ->
            assertThat(context).hasNotFailed()
            assertThat(context.getBean(OidcProtocolProperties::class.java).issuerUrl)
                .isEqualTo("http://uiam:8081")
        }
    }

    @Test
    fun `UIAM_PROTOCOL_OIDC_ISSUER_URL wins over OAUTH2_ISSUER_URL`() {
        runner.withPropertyValues(
            "OAUTH2_ISSUER_URL=http://uiam:8081",
            "UIAM_PROTOCOL_OIDC_ISSUER_URL=http://oidc-override:9090"
        ).run { context ->
            assertThat(context).hasNotFailed()
            assertThat(context.getBean(OidcProtocolProperties::class.java).issuerUrl)
                .isEqualTo("http://oidc-override:9090")
        }
    }
}
