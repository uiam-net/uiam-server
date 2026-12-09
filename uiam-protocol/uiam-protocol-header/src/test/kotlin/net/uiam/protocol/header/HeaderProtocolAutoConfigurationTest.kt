package net.uiam.protocol.header

import org.junit.jupiter.api.Test
import org.springframework.beans.factory.ObjectProvider
import org.springframework.boot.test.context.runner.ApplicationContextRunner
import org.springframework.context.annotation.ComponentScan
import org.springframework.context.annotation.Configuration
import org.springframework.context.support.StaticApplicationContext
import org.springframework.security.oauth2.jwt.JwtDecoder
import org.springframework.web.bind.annotation.RequestMethod
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping
import net.uiam.protocol.header.config.HeaderProtocolAutoConfiguration
import net.uiam.protocol.header.controller.HeaderUserinfoController
import net.uiam.protocol.header.provider.HeaderProtocolProvider
import net.uiam.protocol.header.service.Oauth2ProxyConfigGenerator
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Header 协议装配契约测试（review fix）：
 *
 * 1. 硬性保证 `uiam.protocol.header.enabled=false` 真正关停端点——controller 类上
 *    @ConditionalOnProperty 门控组件扫描（唯一注册路径），AutoConfiguration 不再 @Bean
 *    它，不存在依赖 allow-bean-definition-overriding 掩盖的双注册；
 * 2. 通过 MVC RequestMappingHandlerMapping 钉死实际路由 `GET /v1/header/userinfo`
 *    （Spring 7 isHandler 只认 @Controller，@RestController 必须保留），防 mapping 静默回归。
 */
class HeaderProtocolAutoConfigurationTest {

    private val autoconfigRunner = ApplicationContextRunner()
        .withUserConfiguration(HeaderProtocolAutoConfiguration::class.java)

    /**
     * 扫描 header 协议整个包（显式包名字符串：basePackageClasses 只取该类所在包 .config，
     * 会漏掉 controller 子包）：模拟 UiamServerApplication
     * scanBasePackages=["net.uiam", ...] 对 header 模块的组件扫描。
     */
    @Configuration(proxyBeanMethods = false)
    @ComponentScan("net.uiam.protocol.header")
    open class ScanConfig

    // ========== 自动配置：generator 门控 ==========

    @Test
    fun `autoconfiguration registers generator by default (matchIfMissing)`() {
        autoconfigRunner.run { context ->
            assertTrue(context.containsBean("oauth2ProxyConfigGenerator"))
        }
    }

    @Test
    fun `enabled false unregisters generator`() {
        autoconfigRunner
            .withPropertyValues("uiam.protocol.header.enabled=false")
            .run { context ->
                assertFalse(context.containsBean("oauth2ProxyConfigGenerator"))
                assertTrue(context.getBeansOfType(Oauth2ProxyConfigGenerator::class.java).isEmpty())
            }
    }

    // ========== controller：扫描为唯一注册路径 + 同一开关门控 ==========

    @Test
    fun `component scan registers controller by default`() {
        ApplicationContextRunner()
            .withUserConfiguration(ScanConfig::class.java)
            .run { context ->
                assertEquals(
                    1,
                    context.getBeansOfType(HeaderUserinfoController::class.java).size,
                    "默认开启时扫描注册且仅注册一个 controller bean"
                )
            }
    }

    @Test
    fun `component scan skips controller when enabled false - endpoint really off`() {
        ApplicationContextRunner()
            .withPropertyValues("uiam.protocol.header.enabled=false")
            .withUserConfiguration(ScanConfig::class.java)
            .run { context ->
                assertTrue(
                    context.getBeansOfType(HeaderUserinfoController::class.java).isEmpty(),
                    "enabled=false 时组件扫描必须跳过 controller（类上 @ConditionalOnProperty 门控）"
                )
            }
    }

    @Test
    fun `autoconfiguration never registers the controller - no double registration`() {
        autoconfigRunner.run { context ->
            assertTrue(
                context.getBeansOfType(HeaderUserinfoController::class.java).isEmpty(),
                "AutoConfiguration 刻意不 @Bean controller：扫描是唯一注册路径，杜绝双注册"
            )
        }
    }

    // ========== 硬裁定：provider 不得入容器 ==========

    @Test
    fun `provider is never registered as a bean`() {
        ApplicationContextRunner()
            .withUserConfiguration(ScanConfig::class.java)
            .run { context ->
                assertTrue(
                    context.getBeansOfType(HeaderProtocolProvider::class.java).isEmpty(),
                    "HeaderProtocolProvider 硬裁定：不得进入 Spring 容器/ProtocolRegistry"
                )
            }
    }

    // ========== 路由钉死：GET /v1/header/userinfo ==========

    @Test
    fun `controller maps exactly GET v1-slash-header-slash-userinfo`() {
        val context = StaticApplicationContext()
        context.registerBean(
            "headerUserinfoController",
            HeaderUserinfoController::class.java,
            java.util.function.Supplier { HeaderUserinfoController(StubObjectProvider(null)) }
        )
        context.refresh()
        try {
            val handlerMapping = RequestMappingHandlerMapping().apply {
                applicationContext = context
                afterPropertiesSet()
            }

            val mappings = handlerMapping.handlerMethods
            assertEquals(1, mappings.size, "controller 只允许暴露一条路由")

            val (info, handler) = mappings.entries.single()
            assertEquals(
                setOf("/v1/header/userinfo"),
                info.pathPatternsCondition?.patternValues,
                "路由必须钉死在 /v1/header/userinfo"
            )
            assertEquals(setOf(RequestMethod.GET), info.methodsCondition.methods)
            assertEquals(HeaderUserinfoController::class.java, handler.beanType)
        } finally {
            context.close()
        }
    }

    private class StubObjectProvider(private val decoder: JwtDecoder?) : ObjectProvider<JwtDecoder> {
        override fun getIfAvailable(): JwtDecoder? = decoder
    }
}
