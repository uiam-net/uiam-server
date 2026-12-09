package net.uiam.audit.aspect

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.times
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.aspectj.lang.ProceedingJoinPoint
import org.aspectj.lang.reflect.MethodSignature
import org.springframework.core.annotation.Order
import org.springframework.stereotype.Component
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.AuditIgnore
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import tools.jackson.databind.ObjectMapper

/**
 * 全局兜底审计切面冒烟（integration-scenarios 030）。
 *
 * 历史缺陷：切面只有 @Aspect 没有 @Component，全仓零注册——整个兜底审计面是死代码。
 * 本测试类防止该回归：①类必须带 @Component；②激活后核心语义（@Audited 去重、GET 跳过、
 * @AuditIgnore 跳过、凭证类操作 SECURITY+HIGH、失败也留痕）逐条钉死。
 */
class GlobalControllerAuditAspectTest {

    /** 模拟应用管理控制器（类名含 Application → 应用管理） */
    @RestController
    open class DummyApplicationController {
        @PostMapping("/apps")
        open fun createApplication(): Map<String, Any> = mapOf("id" to "9", "name" to "示例应用")

        @PostMapping("/apps/reset-secret")
        open fun resetSecret(): Map<String, Any> = mapOf("id" to "9")

        @GetMapping("/apps/9")
        open fun getApplication(): Map<String, Any> = mapOf("id" to "9")

        @Audited(
            type = AuditTypeEnum.SECURITY,
            action = AuditActionEnum.SECRET_RESET,
            module = "应用管理",
            description = "显式审计的方法"
        )
        @PostMapping("/apps/audited")
        open fun explicitlyAudited(): Map<String, Any> = mapOf("id" to "1")

        @AuditIgnore
        @PostMapping("/apps/ignored")
        open fun ignoredWrite(): Map<String, Any> = mapOf("id" to "1")

        @PostMapping("/apps/fail")
        open fun failingWrite(): Map<String, Any> = throw IllegalStateException("quota exceeded")
    }

    /** 模拟 OAuth2ManagementController：类名不含 Application，模块/目标推断仍应落到应用管理 */
    @RestController
    open class DummyOAuth2ManagementController {
        @PostMapping("/apps/5/activate")
        open fun activateApplication(): Map<String, Any> = mapOf("id" to "5")
    }

    /** 模拟 ApiKeyIntrospectController：首个参数是 X-Introspect-Token 共享密钥头（缺陷 #4 场景） */
    @RestController
    open class DummyIntrospectController {
        @PostMapping("/v1/api-keys/introspect")
        open fun introspect(
            @RequestHeader(value = "X-Introspect-Token", required = false) callerToken: String?,
            @RequestBody req: Map<String, Any>
        ): Map<String, Any> = mapOf("active" to true)
    }

    /** 模拟敏感名查询参数（refresh_token）与合法路径变量 ID 的对照 */
    @RestController
    open class DummyParamController {
        @PostMapping("/v1/tokens/refresh")
        open fun refresh(
            @RequestParam("refresh_token") refreshToken: String
        ): Map<String, Any> = mapOf("access_token" to "at")

        @PostMapping("/apps/{id}/activate")
        open fun activate(@PathVariable id: String): Map<String, Any> = mapOf("id" to id)
    }

    private val auditLogService = mock(IAuditLogService::class.java)
    private val identifierResolver = mock(AuditIdentifierResolver::class.java)
    private val aspect = GlobalControllerAuditAspect(
        auditLogService, identifierResolver, ObjectMapper(), AuditSubjectResolver(ObjectMapper())
    )

    private fun capturedLog(): AuditLogEntity {
        val captor = ArgumentCaptor.forClass(AuditLogEntity::class.java)
        verify(auditLogService, times(1)).saveAsync(captor.capture() ?: AuditLogEntity())
        return captor.value!!
    }

    private fun invokeOn(controller: Any, methodName: String): Any? {
        return invokeOnWithArgs(controller, methodName, arrayOfNulls<Any>(0))
    }

    private fun invokeOnWithArgs(controller: Any, methodName: String, args: Array<Any?>): Any? {
        val method = controller.javaClass.methods.first { it.name == methodName }
        val joinPoint = mock(ProceedingJoinPoint::class.java)
        val signature = mock(MethodSignature::class.java)
        `when`(signature.method).thenReturn(method)
        `when`(joinPoint.signature).thenReturn(signature)
        `when`(joinPoint.target).thenReturn(controller)
        `when`(joinPoint.args).thenReturn(args)
        `when`(joinPoint.proceed()).thenAnswer { mapOf<String, Any>("id" to "9") }
        return aspect.aroundController(joinPoint)
    }

    @Test
    fun `aspect is a spring bean - regression guard for the dead-aspect bug`() {
        // 030 的根因：切面只有 @Aspect 无 @Component，全仓零注册不生效
        assertNotNull(
            GlobalControllerAuditAspect::class.java.getAnnotation(Component::class.java),
            "GlobalControllerAuditAspect 必须注册为 Spring Bean（@Component）"
        )
        assertNotNull(GlobalControllerAuditAspect::class.java.getAnnotation(Order::class.java))
    }

    @Test
    fun `plain POST write is audited as CREATE with inferred module and target`() {
        invokeOn(DummyApplicationController(), "createApplication")

        val log = capturedLog()
        assertEquals(AuditActionEnum.CREATE.code, log.action)
        assertEquals(AuditTypeEnum.DATA.code, log.auditType)
        assertEquals("应用管理", log.module)
        assertEquals("Application", log.targetType)
        assertEquals(RiskLevelEnum.MEDIUM.code, log.riskLevel)
        assertNotNull(log.result)
    }

    @Test
    fun `credential operation is audited as SECURITY with HIGH risk`() {
        invokeOn(DummyApplicationController(), "resetSecret")

        val log = capturedLog()
        assertEquals(AuditTypeEnum.SECURITY.code, log.auditType)
        assertEquals(RiskLevelEnum.HIGH.code, log.riskLevel)
        // POST 形式的凭证操作语义是"替换"而非"创建"
        assertEquals(AuditActionEnum.UPDATE.code, log.action)
    }

    @Test
    fun `oauth2management class name still maps to application module`() {
        invokeOn(DummyOAuth2ManagementController(), "activateApplication")

        val log = capturedLog()
        assertEquals("应用管理", log.module)
        assertEquals("Application", log.targetType)
    }

    @Test
    fun `explicitly audited method is skipped by fallback - no double record`() {
        invokeOn(DummyApplicationController(), "explicitlyAudited")

        verify(auditLogService, never()).saveAsync(org.mockito.ArgumentMatchers.any(AuditLogEntity::class.java) ?: AuditLogEntity())
    }

    @Test
    fun `audit ignored method is skipped`() {
        invokeOn(DummyApplicationController(), "ignoredWrite")

        verify(auditLogService, never()).saveAsync(org.mockito.ArgumentMatchers.any(AuditLogEntity::class.java) ?: AuditLogEntity())
    }

    @Test
    fun `query method is skipped`() {
        invokeOn(DummyApplicationController(), "getApplication")

        verify(auditLogService, never()).saveAsync(org.mockito.ArgumentMatchers.any(AuditLogEntity::class.java) ?: AuditLogEntity())
    }

    @Test
    fun `failed write is still audited as FAILURE and exception propagates`() {
        val controller = DummyApplicationController()
        val method = controller.javaClass.methods.first { it.name == "failingWrite" }
        val joinPoint = mock(ProceedingJoinPoint::class.java)
        val signature = mock(MethodSignature::class.java)
        `when`(signature.method).thenReturn(method)
        `when`(joinPoint.signature).thenReturn(signature)
        `when`(joinPoint.target).thenReturn(controller)
        `when`(joinPoint.args).thenReturn(arrayOfNulls<Any>(0))
        `when`(joinPoint.proceed()).thenThrow(IllegalStateException("quota exceeded"))

        val ex = assertThrows<IllegalStateException> { aspect.aroundController(joinPoint) }
        assertEquals("quota exceeded", ex.message)

        val log = capturedLog()
        assertEquals("FAILURE", log.result)
        assertTrue(log.errorMessage!!.contains("quota exceeded"), log.errorMessage)
    }

    @Test
    fun `request header secret never leaks into description or targetId`() {
        val secret = "introspect-shared-secret-0123" // 29 字符：命中 ≤32 的 ID 提取窗口
        invokeOnWithArgs(
            DummyIntrospectController(), "introspect",
            arrayOf(secret, mapOf<String, Any>("api_key" to "sk-live-abcdef0123456789"))
        )

        val log = capturedLog()
        assertFalse(log.description?.contains(secret) ?: false, "description 泄漏头密钥: ${log.description}")
        assertFalse(log.targetId?.toString()?.contains(secret) ?: false, "targetId 泄漏头密钥: ${log.targetId}")
        assertFalse(log.targetName?.contains(secret) ?: false, "targetName 泄漏头密钥: ${log.targetName}")
    }

    @Test
    fun `sensitive named request param never leaks into description`() {
        val refreshToken = "rt-secret-0123456789abcdef0123"
        invokeOnWithArgs(DummyParamController(), "refresh", arrayOf(refreshToken))

        val log = capturedLog()
        assertFalse(log.description?.contains(refreshToken) ?: false, "description 泄漏 refresh_token: ${log.description}")
    }

    @Test
    fun `path variable string id is still recorded as target id - no over blocking`() {
        invokeOnWithArgs(DummyParamController(), "activate", arrayOf("app-42"))

        val log = capturedLog()
        assertTrue(log.description!!.contains("app-42"), log.description)
        org.mockito.Mockito.verify(identifierResolver)
            .resolveTargetInternalId(org.mockito.ArgumentMatchers.any(), org.mockito.ArgumentMatchers.eq("app-42"))
    }
}
