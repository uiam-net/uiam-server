package net.uiam.protocol.oidc.audit

import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.beans.factory.ObjectProvider
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.service.IAuditLogService

/**
 * 006：/oidc/logout 与 /oidc/revoke 的 filter 型端点审计——经 IAuditLogService.saveAsync
 * （@Audited 切面同一通道），无审计装配时静默降级为 debug 日志。
 */
class OidcEndpointAuditRecorderTest {

    @Suppress("UNCHECKED_CAST")
    private val provider = Mockito.mock(ObjectProvider::class.java) as ObjectProvider<IAuditLogService>
    private val auditService = Mockito.mock(IAuditLogService::class.java)

    @Test
    fun `recordLogout saves security-logout entity with module and actors`() {
        Mockito.`when`(provider.getIfAvailable()).thenReturn(auditService)

        OidcEndpointAuditRecorder(provider).recordLogout(principalName = "u-42", clientId = "cli-1", success = true)

        val captor = org.mockito.ArgumentCaptor.forClass(AuditLogEntity::class.java)
        Mockito.verify(auditService).saveAsync(captor.capture() ?: AuditLogEntity())
        val entity = captor.value
        org.junit.jupiter.api.Assertions.assertEquals(AuditTypeEnum.SECURITY.code, entity.auditType)
        org.junit.jupiter.api.Assertions.assertEquals(AuditActionEnum.LOGOUT.code, entity.action)
        org.junit.jupiter.api.Assertions.assertEquals("u-42", entity.username)
        org.junit.jupiter.api.Assertions.assertEquals("OAuth2 协议端点", entity.module)
        org.junit.jupiter.api.Assertions.assertTrue(entity.description!!.contains("end_session"))
    }

    @Test
    fun `recordTokenRevocation saves TOKEN_REVOKE entity`() {
        Mockito.`when`(provider.getIfAvailable()).thenReturn(auditService)

        OidcEndpointAuditRecorder(provider)
            .recordTokenRevocation(principalName = "u-42", clientId = "cli-1", success = true)

        val captor = org.mockito.ArgumentCaptor.forClass(AuditLogEntity::class.java)
        Mockito.verify(auditService).saveAsync(captor.capture() ?: AuditLogEntity())
        org.junit.jupiter.api.Assertions.assertEquals(AuditActionEnum.TOKEN_REVOKE.code, captor.value.action)
    }

    @Test
    fun `missing audit service degrades silently`() {
        Mockito.`when`(provider.getIfAvailable()).thenReturn(null)

        OidcEndpointAuditRecorder(provider).recordLogout(principalName = null, clientId = null, success = false)

        Mockito.verifyNoInteractions(auditService)
    }
}
