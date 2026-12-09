package net.uiam.authz.security.expression

import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.context.RequestContext

/**
 * @authz SpEL bean 测试（多模型权限系统 Spring Security 表达式层）
 */
class AuthzExpressionBeanTest {

    private val checker: ModelRoutedPermissionChecker =
        Mockito.mock(ModelRoutedPermissionChecker::class.java)
    private val bean = AuthzExpressionBean(checker)

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setSpaceId(9L)
        RequestContext.setUserId(42L)
    }

    @AfterEach
    fun clearContext() {
        RequestContext.clear()
    }

    @Test
    fun `hasPermission is OR semantics`() {
        Mockito.`when`(checker.hasPermission(42L, "a")).thenReturn(false)
        Mockito.`when`(checker.hasPermission(42L, "b")).thenReturn(true)

        assertTrue(bean.hasPermission("a", "b"))
        assertFalse(bean.hasPermission("a"))
    }

    @Test
    fun `hasAllPermissions is AND semantics`() {
        Mockito.`when`(checker.hasPermission(42L, "a")).thenReturn(true)
        Mockito.`when`(checker.hasPermission(42L, "b")).thenReturn(false)

        assertFalse(bean.hasAllPermissions("a", "b"))
        assertTrue(bean.hasAllPermissions("a"))
    }

    @Test
    fun `empty codes deny`() {
        assertFalse(bean.hasPermission())
        assertFalse(bean.hasAllPermissions())
    }

    @Test
    fun `no user context denies without checker call`() {
        RequestContext.clear()

        assertFalse(bean.hasPermission("a"))
        Mockito.verifyNoInteractions(checker)
    }

    @Test
    fun `hasResourcePermission delegates with resource coordinates`() {
        Mockito.`when`(
            checker.hasResourcePermission(42L, "read", "document", "u-doc-1")
        ).thenReturn(true)

        assertTrue(bean.hasResourcePermission("read", "document", "u-doc-1"))
    }
}
