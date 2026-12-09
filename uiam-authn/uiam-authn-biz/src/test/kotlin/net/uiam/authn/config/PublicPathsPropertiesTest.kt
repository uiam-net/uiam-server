package net.uiam.authn.config

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.boot.context.properties.bind.Bindable
import org.springframework.boot.context.properties.bind.Binder
import org.springframework.boot.context.properties.source.MapConfigurationPropertySource
import org.springframework.core.env.StandardEnvironment

/**
 * 公开端点扩展清单（integration-scenarios 015）：
 * yml/环境变量经 `uiam.security.public-paths.additional-paths` 注入，
 * 空白项剔除（容错手误），默认空 = 不追加任何路径。
 */
class PublicPathsPropertiesTest {

    private fun binderOf(properties: Map<String, String>): Binder {
        val environment = StandardEnvironment()
        environment.propertySources.addFirst(
            org.springframework.core.env.MapPropertySource("test", properties)
        )
        return Binder.get(environment)
    }

    @Test
    fun `defaults to no additional paths`() {
        val props = PublicPathsProperties()
        assertTrue(props.effectivePaths().isEmpty(), "默认不追加任何公开路径")
    }

    @Test
    fun `effective paths trims and drops blanks`() {
        val props = PublicPathsProperties(
            additionalPaths = listOf(" /v1/portal/** ", "", "  ", "/v1/widget/**")
        )
        assertEquals(listOf("/v1/portal/**", "/v1/widget/**"), props.effectivePaths())
    }

    @Test
    fun `binds from relaxed yml key and comma separated env style value`() {
        // 环境变量注入形态：UIAM_SECURITY_ADDITIONAL_PUBLIC_PATHS=/a/**,/b/**
        val bound = binderOf(mapOf("uiam.security.public-paths.additional-paths" to "/v1/portal/**,/v1/faq/**"))
            .bind("uiam.security.public-paths", Bindable.of(PublicPathsProperties::class.java))
            .get()

        assertEquals(listOf("/v1/portal/**", "/v1/faq/**"), bound.effectivePaths())
    }

    @Test
    fun `empty env value binds to empty list`() {
        // ${UIAM_SECURITY_ADDITIONAL_PUBLIC_PATHS:} 空默认值 → 空 List，不产生空白路径项
        val bound = binderOf(mapOf("uiam.security.public-paths.additional-paths" to ""))
            .bind("uiam.security.public-paths", Bindable.of(PublicPathsProperties::class.java))
            .get()

        assertTrue(bound.effectivePaths().isEmpty())
    }
}
