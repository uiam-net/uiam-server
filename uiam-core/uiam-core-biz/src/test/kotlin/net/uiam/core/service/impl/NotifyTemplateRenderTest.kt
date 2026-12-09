package net.uiam.core.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import net.uiam.core.domain.entity.NotifyTemplateEntity
import java.time.OffsetDateTime

/**
 * 通知模板渲染逻辑单测（纯逻辑，无 DB 依赖）。
 *
 * @author UIAM Team
 */
@DisplayName("通知模板渲染逻辑测试")
class NotifyTemplateRenderTest {

    private val service = NotifyTemplateServiceImpl(
        // repository 在渲染测试中不被调用（直接调 renderEntity），传 mock/null 不可行，
        // 因此复用 renderEntity 这条不依赖 repository 的路径。
        repository = org.mockito.Mockito.mock(net.uiam.core.repository.NotifyTemplateRepository::class.java)
    )

    private fun template(title: String?, content: String?): NotifyTemplateEntity =
        NotifyTemplateEntity(
            id = 1L, uuid = "t-1", tenantId = 0L, spaceId = 0L,
            code = "welcome", name = "欢迎", channel = "email",
            title = title, content = content, status = 1, updatedAt = OffsetDateTime.now()
        )

    @Test
    @DisplayName("正常变量替换")
    fun testNormalReplacement() {
        val rendered = service.renderEntity(
            template("Hello, \${user}!", "Welcome \${user}, your code is \${code}."),
            mapOf("user" to "Alice", "code" to "123456")
        )
        assertEquals("Hello, Alice!", rendered.title)
        assertEquals("Welcome Alice, your code is 123456.", rendered.content)
    }

    @Test
    @DisplayName("缺失变量保留原占位符")
    fun testMissingVariableKeptAsIs() {
        val rendered = service.renderEntity(
            template("Hi \${user}", "code=\${code}"),
            mapOf("user" to "Bob") // code 缺失
        )
        assertEquals("Hi Bob", rendered.title)
        assertEquals("code=\${code}", rendered.content)
    }

    @Test
    @DisplayName("null 变量同样保留占位符")
    fun testNullVariableKeptAsIs() {
        val rendered = service.renderEntity(
            template("\${greeting} \${user}", null),
            mapOf("greeting" to null, "user" to "Carol")
        )
        assertEquals("\${greeting} Carol", rendered.title)
        assertNull(rendered.content)
    }

    @Test
    @DisplayName("无变量的模板原样返回")
    fun testNoVariables() {
        val rendered = service.renderEntity(
            template("Static Title", "Static Content"),
            mapOf("unused" to "x")
        )
        assertEquals("Static Title", rendered.title)
        assertEquals("Static Content", rendered.content)
    }

    @Test
    @DisplayName("特殊字符安全替换（不触发正则元字符）")
    fun testSpecialChars() {
        val rendered = service.renderEntity(
            template("\${v}", null),
            mapOf("v" to "\$100 (group)")
        )
        assertEquals("\$100 (group)", rendered.title)
    }

    @Test
    @DisplayName("变量名仅匹配合法标识符")
    fun testInvalidVarNameNotMatched() {
        val rendered = service.renderEntity(
            template("\${0invalid} \${valid}", null),
            mapOf("valid" to "OK")
        )
        // \${0invalid} 以数字开头，不匹配，原样保留
        assertTrue(rendered.title!!.contains("\${0invalid}"))
        assertTrue(rendered.title!!.endsWith(" OK"))
    }
}
