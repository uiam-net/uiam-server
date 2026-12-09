package net.uiam.audit.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.audit.controller.system.AuditLogController
import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.query.QueryPageQuery
import net.uiam.audit.domain.resp.AuditLogResp
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import net.uiam.authn.service.IApplicationService
import net.uiam.authz.service.IRoleService
import net.uiam.dept.service.IOrganizationService
import java.time.OffsetDateTime
import kotlin.reflect.full.memberFunctions
import kotlin.reflect.full.memberProperties
import kotlin.reflect.jvm.jvmErasure

class AuditLogUuidContractTest {

    @Test
    fun `audit log entity should expose internal and public identifiers without mybatis annotations`() {
        val properties = AuditLogEntity::class.memberProperties.associateBy { it.name }
        assertTrue(properties.containsKey("uuid"))
        assertEquals(Long::class, properties.getValue("id").returnType.jvmErasure)
        assertEquals(String::class, properties.getValue("uuid").returnType.jvmErasure)
    }

    @Test
    fun `audit log response and query should expose uuid identifiers`() {
        val responseProperties = AuditLogResp::class.memberProperties.associateBy { it.name }
        val queryProperties = QueryPageQuery::class.memberProperties.associateBy { it.name }
        val controllerMethod = AuditLogController::class.memberFunctions
            .first { it.name == "findRecentByUserId" }
        val userIdParameter = controllerMethod.parameters.first { it.name == "userId" }

        assertEquals(String::class, responseProperties.getValue("id").returnType.jvmErasure)
        assertEquals(Long::class, responseProperties.getValue("internalId").returnType.jvmErasure)
        assertEquals(String::class, responseProperties.getValue("userId").returnType.jvmErasure)
        assertEquals(Long::class, responseProperties.getValue("internalUserId").returnType.jvmErasure)
        assertEquals(String::class, responseProperties.getValue("targetId").returnType.jvmErasure)
        assertEquals(Long::class, responseProperties.getValue("internalTargetId").returnType.jvmErasure)
        assertEquals(String::class, queryProperties.getValue("userId").returnType.jvmErasure)
        assertEquals(String::class, userIdParameter.type.jvmErasure)
    }

    @Test
    fun `audit log assembler should map internal identifiers to uuids`() {
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val tenantBaseService = mock(ITenantBaseService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        val applicationService = mock(IApplicationService::class.java)
        val roleService = mock(IRoleService::class.java)
        val organizationService = mock(IOrganizationService::class.java)
        val resolver = AuditIdentifierResolver(
            membershipBaseService,
            tenantBaseService,
            spaceService,
            applicationService,
            roleService,
            organizationService
        )
        val assembler = AuditLogViewAssembler(resolver)
        val logUuid = "0197805d-77bb-73fb-8d47-111111111111"
        val tenantUuid = "0197805d-77bb-73fb-8d47-222222222222"
        val membershipUuid = "0197805d-77bb-73fb-8d47-333333333333"
        val spaceUuid = "0197805d-77bb-73fb-8d47-444444444444"

        `when`(tenantBaseService.getByCode("tenant-alpha")).thenReturn(
            TenantResp(id = tenantUuid, internalId = 2002L, code = "tenant-alpha")
        )
        `when`(membershipBaseService.getById(3003L)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 3003L,
                tenantId = tenantUuid,
                internalTenantId = 2002L,
                spaceId = null,
                internalSpaceId = null,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now()
            )
        )
        `when`(spaceService.getById(4004L)).thenReturn(
            SpaceResp(
                id = spaceUuid,
                internalId = 4004L,
                code = "main",
                name = "Main Space",
                tenantId = tenantUuid,
                internalTenantId = 2002L,
                description = null,
                status = 1,
                createdAt = "2026-04-24T00:00:00Z",
                updatedAt = "2026-04-24T00:00:00Z"
            )
        )

        val resp = assembler.toResp(
            AuditLogEntity(
                id = 1001L,
                uuid = logUuid,
                tenantCode = "tenant-alpha",
                userId = 3003L,
                username = "alice",
                targetType = "Space",
                targetId = 4004L,
                result = "SUCCESS"
            )
        )

        assertEquals(logUuid, resp.id)
        assertEquals(1001L, resp.internalId)
        assertEquals(tenantUuid, resp.tenantId)
        assertEquals(membershipUuid, resp.userId)
        assertEquals(3003L, resp.internalUserId)
        assertEquals(spaceUuid, resp.targetId)
        assertEquals(4004L, resp.internalTargetId)
    }

    @Test
    fun `audit log controller should look up logs by uuid identifier`() {
        val service = mock(IAuditLogService::class.java)
        val membershipBaseService = mock(IMembershipBaseService::class.java)
        val tenantBaseService = mock(ITenantBaseService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        val applicationService = mock(IApplicationService::class.java)
        val roleService = mock(IRoleService::class.java)
        val organizationService = mock(IOrganizationService::class.java)
        val resolver = AuditIdentifierResolver(
            membershipBaseService,
            tenantBaseService,
            spaceService,
            applicationService,
            roleService,
            organizationService
        )
        val controller = AuditLogController(
            service,
            AuditLogViewAssembler(resolver),
            resolver
        )
        val logUuid = "0197805d-77bb-73fb-8d47-555555555555"
        val tenantUuid = "0197805d-77bb-73fb-8d47-666666666666"
        val membershipUuid = "0197805d-77bb-73fb-8d47-777777777777"

        `when`(service.getById(logUuid)).thenReturn(
            AuditLogEntity(
                id = 1001L,
                uuid = logUuid,
                tenantCode = "tenant-alpha",
                userId = 3003L,
                username = "alice"
            )
        )
        `when`(tenantBaseService.getByCode("tenant-alpha")).thenReturn(
            TenantResp(id = tenantUuid, internalId = 2002L, code = "tenant-alpha")
        )
        `when`(membershipBaseService.getById(3003L)).thenReturn(
            MembershipResp(
                id = membershipUuid,
                internalId = 3003L,
                tenantId = tenantUuid,
                internalTenantId = 2002L,
                spaceId = null,
                internalSpaceId = null,
                username = "alice",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = OffsetDateTime.now(),
                updatedAt = OffsetDateTime.now()
            )
        )

        RequestContext.setTenant(2002L, "tenant-alpha")
        val resp = try {
            controller.getById(logUuid)
        } finally {
            RequestContext.clear()
        }

        assertEquals(logUuid, resp.id)
        assertEquals(membershipUuid, resp.userId)
        assertEquals(1001L, resp.internalId)
    }
}
