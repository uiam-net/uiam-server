package net.uiam.core.service.identity.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.springframework.http.HttpStatus
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.UserBatchImportReq
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceQuotaService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 存量用户批量导入单测（纯 Mockito，不连库）。
 *
 * 覆盖迁移工具的关键契约（integration-scenarios/013）：
 * - 幂等：external_id 已存在 → EXISTED，不再创建；
 * - 单条失败（如用户名冲突）只标记 FAILED，不中断其余条目；
 * - 配额预检：开始前整体拒绝（可读错误），而非中途失败；
 * - 可选初始密码走凭证服务。
 */
class UserBatchImportServiceTest {

    private val membershipInternalService: IMembershipInternalService = mock(IMembershipInternalService::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val quotaService: ISpaceQuotaService = mock(ISpaceQuotaService::class.java)
    private val credentialBaseService: ICredentialBaseService = mock(ICredentialBaseService::class.java)

    private val service = UserBatchImportService(
        membershipInternalService, membershipRepository, quotaService, credentialBaseService
    )

    private val tenantId = 100L
    private val spaceId = 200L

    private fun item(
        externalId: String,
        username: String,
        password: String? = null
    ) = UserBatchImportReq(
        username = username,
        externalId = externalId,
        displayName = null,
        email = null,
        phone = null,
        memberType = null,
        password = password
    )

    private fun quotaUnlimited() {
        `when`(quotaService.getMaxUsers(tenantId)).thenReturn(-1)
    }

    @Test
    fun `existing external id is reported as EXISTED without re-creating`() {
        quotaUnlimited()
        `when`(membershipInternalService.getByExternalId(tenantId, "40101"))
            .thenReturn(MembershipEntity(id = 501L, uuid = "uuid-501", username = "13800000001", externalId = "40101"))

        val resp = service.batchImport(tenantId, spaceId, listOf(item("40101", "13800000001")))

        assertEquals(1, resp.total)
        assertEquals(0, resp.created)
        assertEquals(1, resp.existed)
        assertEquals("EXISTED", resp.items.single().status)
        assertEquals("uuid-501", resp.items.single().membershipId)
        verify(membershipInternalService, never()).createWithProfile(
            anyLong(), anyLong(), anyString(), any(), any(), any(), anyString(), any()
        )
    }

    @Test
    fun `new item creates membership and returns uuid`() {
        quotaUnlimited()
        `when`(membershipInternalService.getByExternalId(tenantId, "40101")).thenReturn(null)
        `when`(membershipInternalService.createWithProfile(
            tenantId = tenantId, spaceId = spaceId, username = "13800000001",
            email = null, phone = null, displayName = null,
            memberType = "STANDARD", externalId = "40101"
        )).thenReturn(MembershipEntity(id = 501L, uuid = "uuid-501", username = "13800000001"))

        val resp = service.batchImport(tenantId, spaceId, listOf(item("40101", "13800000001")))

        assertEquals("CREATED", resp.items.single().status)
        assertEquals("uuid-501", resp.items.single().membershipId)
        // 未提供密码 → 不创建密码凭证
        verify(credentialBaseService, never()).createPasswordCredentialForMembership(anyLong(), anyLong(), anyString(), any())
    }

    @Test
    fun `password provided creates credential for created membership`() {
        quotaUnlimited()
        `when`(membershipInternalService.getByExternalId(tenantId, "40101")).thenReturn(null)
        `when`(membershipInternalService.createWithProfile(
            tenantId = tenantId, spaceId = spaceId, username = "13800000001",
            email = null, phone = null, displayName = null,
            memberType = "STANDARD", externalId = "40101"
        )).thenReturn(MembershipEntity(id = 501L, uuid = "uuid-501", username = "13800000001"))

        service.batchImport(tenantId, spaceId, listOf(item("40101", "13800000001", password = "init-pass")))

        verify(credentialBaseService).createPasswordCredentialForMembership(501L, tenantId, "13800000001", "init-pass")
    }

    @Test
    fun `single row failure does not abort the batch`() {
        quotaUnlimited()
        `when`(membershipInternalService.getByExternalId(tenantId, "40101")).thenReturn(null)
        `when`(membershipInternalService.getByExternalId(tenantId, "40001")).thenReturn(null)
        `when`(membershipInternalService.createWithProfile(
            tenantId = tenantId, spaceId = spaceId, username = "13800000001",
            email = null, phone = null, displayName = null,
            memberType = "STANDARD", externalId = "40101"
        )).thenThrow(ProblemException(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS.problemCode, "该用户名已被使用"))
        `when`(membershipInternalService.createWithProfile(
            tenantId = tenantId, spaceId = spaceId, username = "13800000002",
            email = null, phone = null, displayName = null,
            memberType = "STANDARD", externalId = "40001"
        )).thenReturn(MembershipEntity(id = 502L, uuid = "uuid-502", username = "13800000002"))

        val resp = service.batchImport(
            tenantId, spaceId,
            listOf(item("40101", "13800000001"), item("40001", "13800000002"))
        )

        assertEquals(2, resp.total)
        assertEquals(1, resp.created)
        assertEquals(1, resp.failed)
        val failedRow = resp.items.first { it.externalId == "40101" }
        assertEquals("FAILED", failedRow.status)
        assertEquals("该用户名已被使用", failedRow.message)
        assertNull(failedRow.membershipId)
    }

    @Test
    fun `quota preflight rejects the whole batch before any insert`() {
        `when`(quotaService.getMaxUsers(tenantId)).thenReturn(100)
        `when`(membershipRepository.countActiveMembershipsByTenant(tenantId)).thenReturn(99)
        `when`(membershipInternalService.getByExternalId(tenantId, "40101")).thenReturn(null)
        `when`(membershipInternalService.getByExternalId(tenantId, "40001")).thenReturn(null)

        val exception = assertThrows(ProblemException::class.java) {
            service.batchImport(
                tenantId, spaceId,
                listOf(item("40101", "13800000001"), item("40001", "13800000002"))
            )
        }
        assertEquals(ErrorCodeEnum.QUOTA_EXCEEDED.problemCode, exception.code)
        assertTrue(exception.message!!.contains("quota.max_users"), exception.message)
        verify(membershipInternalService, never()).createWithProfile(
            anyLong(), anyLong(), anyString(), any(), any(), any(), anyString(), any()
        )
    }

    @Test
    fun `quota preflight counts only rows that would actually be created`() {
        `when`(quotaService.getMaxUsers(tenantId)).thenReturn(100)
        `when`(membershipRepository.countActiveMembershipsByTenant(tenantId)).thenReturn(100)
        // 40101 已存在（幂等重放），实际只需新建 40001
        `when`(membershipInternalService.getByExternalId(tenantId, "40101"))
            .thenReturn(MembershipEntity(id = 501L, uuid = "uuid-501", username = "13800000001"))
        `when`(membershipInternalService.getByExternalId(tenantId, "40001")).thenReturn(null)

        // 100(现有) + 1(新建) > 100 → 拒绝
        assertThrows(ProblemException::class.java) {
            service.batchImport(tenantId, spaceId, listOf(item("40101", "13800000001"), item("40001", "13800000002")))
        }
    }

    @Test
    fun `empty batch is rejected`() {
        quotaUnlimited()
        val exception = assertThrows(ProblemException::class.java) {
            service.batchImport(tenantId, spaceId, emptyList())
        }
        assertEquals(ErrorCodeEnum.VALIDATION_ERROR.problemCode, exception.code)
    }
}
