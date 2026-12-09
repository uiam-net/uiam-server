package net.uiam.authn.config

import java.nio.file.Files
import java.nio.file.Path
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * 认证 flow 执行面放行段守卫（task-11 fix M）：
 *
 * `/v1/authn/flow-instances` 前缀通配的 permitAll 声明必须存在于 `/v1` 通配
 * authenticated 基线与 anyRequest().denyAll() 兜底**之前**——授权规则是
 * first-match 语义，未来重构一旦把该段移到基线之后，登录页匿名调用会被
 * 401/403 挡住且无测试报错。
 *
 * 源码断言形态（先例：MfaReplayAndCodeGenerationTest 读主源码；不启动上下文，轻量）。
 */
class SecurityConfigFlowInstancesPermitAllTest {

    private val source: String by lazy {
        Files.readAllBytes(
            Path.of("src/main/kotlin/net/uiam/authn/config/SecurityConfig.kt")
        ).decodeToString()
    }

    @Test
    fun `flow instances permitAll section exists before the v1 baseline`() {
        val flowPermitAll = source.indexOf(""".requestMatchers("/v1/authn/flow-instances/**").permitAll()""")
        val v1Baseline = source.indexOf(""".requestMatchers("/v1/**").authenticated()""")
        val denyAll = source.indexOf(".anyRequest().denyAll()")

        assertTrue(flowPermitAll >= 0, "SecurityConfig 缺失 /v1/authn/flow-instances/** 的 permitAll 声明（执行面匿名可达被破坏）")
        assertTrue(v1Baseline >= 0, "SecurityConfig 缺失 /v1/** authenticated 基线（守卫基准失效，检查是否误改）")
        assertTrue(denyAll >= 0, "SecurityConfig 缺失 anyRequest().denyAll() 兜底（守卫基准失效，检查是否误改）")

        assertTrue(
            flowPermitAll < v1Baseline,
            "flow-instances permitAll 段必须位于 /v1/** authenticated 基线之前（first-match：基线在前会先命中并 401 匿名请求）",
        )
        assertTrue(
            flowPermitAll < denyAll,
            "flow-instances permitAll 段必须位于 anyRequest().denyAll() 兜底之前（first-match：兜底在前会直接拒绝）",
        )
    }
}
