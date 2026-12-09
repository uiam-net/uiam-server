package net.uiam.authz.security.expression

import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.security.authentication.TestingAuthenticationToken
import org.springframework.security.core.authority.SimpleGrantedAuthority
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import net.uiam.authz.domain.enums.AuthzModelTypeEnum
import net.uiam.authz.domain.model.ResourceDescriptor
import net.uiam.authz.engine.ModelRoutedPermissionChecker
import net.uiam.core.context.RequestContext

/**
 * PermissionEvaluator 测试（多模型权限系统 Spring Security 表达式层）
 *
 * 路由语义与 @RequiresPermission 切面对齐：RBAC 空间保留 PERM_ authorities 快路径
 * （覆盖 M2M），ABAC/ACL 空间策略引擎唯一权威。
 */
class UiamPermissionEvaluatorTest {

    private val checker: ModelRoutedPermissionChecker =
        Mockito.mock(ModelRoutedPermissionChecker::class.java)
    private val evaluator = UiamPermissionEvaluator(checker)

    @BeforeEach
    fun setUpContext() {
        RequestContext.setTenant(7L, "t7")
        RequestContext.setSpaceId(9L)
        RequestContext.setUserId(42L)
        SecurityContextHolder.clearContext()
    }

    @AfterEach
    fun clearContext() {
        SecurityContextHolder.clearContext()
        RequestContext.clear()
    }

    /** Jwt 作为 principal（claim user_id 生效），authorities 注入 PERM_/ROLE_ */
    private fun userAuth(userId: Long, vararg authorities: String): TestingAuthenticationToken {
        val jwt = Jwt.withTokenValue("t")
            .header("alg", "none")
            .claim("user_id", userId.toString())
            .build()
        val token = TestingAuthenticationToken(
            jwt,
            "n/a",
            authorities.map { SimpleGrantedAuthority(it) },
        )
        token.isAuthenticated = true
        return token
    }

    // ==================== 动作级（target = null） ====================

    @Test
    fun `null target does action level check`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(checker.hasPermission(42L, "doc:read")).thenReturn(true)

        assertTrue(evaluator.hasPermission(userAuth(42L), null, "doc:read"))
    }

    @Test
    fun `rbac space keeps authorities fast path even when engine would deny`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.RBAC)

        val auth = userAuth(42L, "ROLE_x", "PERM_doc:read")

        assertTrue(evaluator.hasPermission(auth, null, "doc:read"))
        Mockito.verify(checker, Mockito.times(0)).hasPermission(Mockito.anyLong(), Mockito.anyString())
    }

    @Test
    fun `abac space ignores authorities fast path`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(checker.hasPermission(42L, "doc:read")).thenReturn(false)

        val auth = userAuth(42L, "PERM_doc:read") // authorities 命中也必须走策略引擎

        assertFalse(evaluator.hasPermission(auth, null, "doc:read"))
        Mockito.verify(checker).hasPermission(42L, "doc:read")
    }

    // ==================== 资源级（targetId + targetType） ====================

    @Test
    fun `target id and type route to resource level check`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ACL)
        Mockito.`when`(checker.hasResourcePermission(42L, "read", "document", "u-doc-1"))
            .thenReturn(true)

        assertTrue(evaluator.hasPermission(userAuth(42L), "u-doc-1", "document", "read"))
    }

    @Test
    fun `resource descriptor target carries type and uuid`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(checker.hasResourcePermission(42L, "read", "document", "u-doc-1"))
            .thenReturn(true)

        assertTrue(
            evaluator.hasPermission(userAuth(42L), ResourceDescriptor("document", "u-doc-1"), "read")
        )
    }

    @Test
    fun `string target treated as uuid with default resource type`() {
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ABAC)
        Mockito.`when`(
            checker.hasResourcePermission(42L, "read", UiamPermissionEvaluator.RESOURCE_TYPE_DEFAULT, "u-doc-1")
        ).thenReturn(true)

        assertTrue(evaluator.hasPermission(userAuth(42L), "u-doc-1", "read"))
    }

    // ==================== fail-closed ====================

    @Test
    fun `unauthenticated denies`() {
        val token = TestingAuthenticationToken("42", "n/a")
        token.isAuthenticated = false
        assertFalse(evaluator.hasPermission(token, null, "doc:read"))
    }

    @Test
    fun `non numeric principal denies on engine bound space`() {
        RequestContext.clear() // M2M 请求上下文无 user_id（先清掉 setUp 设置的 42L）
        RequestContext.setTenant(7L, "t7")
        RequestContext.setSpaceId(9L)
        val token = TestingAuthenticationToken("client-abc", "n/a", listOf(SimpleGrantedAuthority("ROLE_m2m")))
        token.isAuthenticated = true
        Mockito.`when`(checker.currentModel()).thenReturn(AuthzModelTypeEnum.ABAC)

        assertFalse(evaluator.hasPermission(token, null, "doc:read"))
        Mockito.verifyNoInteractions(checker)
    }

    @Test
    fun `unknown target type denies`() {
        assertFalse(evaluator.hasPermission(userAuth(42L), 123, "read"))
    }

    @Test
    fun `non string permission denies`() {
        assertFalse(evaluator.hasPermission(userAuth(42L), null, 123))
    }
}
