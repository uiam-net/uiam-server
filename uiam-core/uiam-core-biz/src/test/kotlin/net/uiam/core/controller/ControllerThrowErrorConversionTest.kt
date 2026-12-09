package net.uiam.core.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.verifyNoInteractions

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken
import org.springframework.security.core.context.SecurityContextHolder
import net.uiam.core.context.RequestContext
import net.uiam.core.controller.system.ExternalMemberController
import net.uiam.core.controller.system.PositionAccountController
import net.uiam.core.domain.req.PositionTransferReq
import net.uiam.core.repository.AccountTransferRepository
import net.uiam.core.service.identity.IIdentityInternalService
import net.uiam.core.controller.tenant.SpaceMembershipController
import net.uiam.core.controller.tenant.TenantSessionController
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.authz.IRoleCheckService
import net.uiam.core.service.authz.IUserRoleAssignmentService
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.org.IOrgMembershipLookup
import net.uiam.core.service.system.ITenantService
import net.uiam.core.service.user.ISpaceService
import net.uiam.authn.service.ICredentialBaseService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import org.springframework.data.redis.core.RedisTemplate

/**
 * 控制器裸异常换接 throwError（R18）代表性单测（纯 Mockito，不连库、不起 Spring 上下文）。
 *
 * 覆盖三类行为变化：
 * - BaseController 共享守卫的业务码（tenant_context_required / authentication_failed / tenant_mismatch）；
 * - 跨空间/跨租户守卫改中性文案 + 同「查不到」码（防枚举，细节落 warn 日志）；
 * - 请求字段校验改 VALIDATION_ERROR（400）。
 */
class ControllerThrowErrorConversionTest {

    /** 暴露 BaseController protected 守卫供单测调用。 */
    private class ExposedBaseController : BaseController() {
        fun requireTenant(): String = requireCurrentTenantId()
        fun adminId(): String = getCurrentAdminId()
        fun validateAccess(resourceTenantId: Long?) = validateTenantAccess(resourceTenantId)
    }

    private val baseController = ExposedBaseController()

    private val redisTemplate = mock(RedisTemplate::class.java) as RedisTemplate<String, String>
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val tenantService = mock(ITenantService::class.java)
    private val roleCheckService = mock(IRoleCheckService::class.java)
    private val tenantSessionController =
        TenantSessionController(redisTemplate, membershipBaseService, tenantService, roleCheckService)

    private val spaceService = mock(ISpaceService::class.java)
    private val externalMemberController = ExternalMemberController(
        mock(IMembershipInternalService::class.java),
        membershipBaseService,
        spaceService
    )

    private val positionAccountController = PositionAccountController(
        mock(IMembershipInternalService::class.java),
        membershipBaseService,
        mock(AccountTransferRepository::class.java),
        mock(IIdentityInternalService::class.java),
        spaceService
    )

    private val spaceRepository = mock(SpaceRepository::class.java)
    private val membershipRepository = mock(MembershipRepository::class.java)
    private val spaceMembershipController = SpaceMembershipController(
        membershipRepository,
        spaceRepository,
        mock(TenantRepository::class.java),
        mock(IMembershipBaseService::class.java),
        mock(IMembershipInternalService::class.java),
        mock(ICredentialBaseService::class.java),
        mock(IUserRoleAssignmentService::class.java),
        mock(IUserRoleQueryService::class.java),
        mock(IMembershipAttributeValuesService::class.java),
        mock(MembershipAttributeRsqlSpecs::class.java),
        mock(IOrgMembershipLookup::class.java)
    )

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
        SecurityContextHolder.clearContext()
    }

    private fun assertBusinessError(errorCode: ErrorCodeEnum, block: () -> Unit): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        return exception
    }

    private fun membershipResp(uuid: String, internalTenantId: Long, internalSpaceId: Long) = MembershipResp(
        id = uuid,
        internalId = 101L,
        tenantId = "tenant-uuid",
        internalTenantId = internalTenantId,
        spaceId = "space-uuid",
        internalSpaceId = internalSpaceId,
        username = "alice",
        memberType = "STANDARD",
        status = 1,
        isPrimary = true,
        createdAt = null,
        updatedAt = null
    )

    // ================================ BaseController ================================

    @Test
    fun `requireCurrentTenantId without tenant context fails TENANT_CONTEXT_REQUIRED`() {
        val exception = assertBusinessError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED) {
            baseController.requireTenant()
        }
        assertEquals("无法获取当前租户ID", exception.detail)
    }

    @Test
    fun `getCurrentAdminId without authentication fails AUTHENTICATION_FAILED and returns principal otherwise`() {
        assertBusinessError(ErrorCodeEnum.AUTHENTICATION_FAILED) {
            baseController.adminId()
        }

        SecurityContextHolder.getContext().authentication =
            UsernamePasswordAuthenticationToken("55", "credentials")
        assertEquals("55", baseController.adminId())
    }

    @Test
    fun `validateTenantAccess passes for same tenant and fails TENANT_MISMATCH otherwise`() {
        RequestContext.setTenantId(9L)

        baseController.validateAccess(9L)

        val exception = assertBusinessError(ErrorCodeEnum.TENANT_MISMATCH) {
            baseController.validateAccess(11L)
        }
        // 中性文案：资源的租户标识只进日志，不回显（按 uuid 取资源时回显等于泄露归属租户）
        assertEquals("无权访问其他租户的数据", exception.detail)
    }

    @Test
    fun `validateTenantAccess treats a resource without tenant as foreign`() {
        RequestContext.setTenantId(9L)

        assertBusinessError(ErrorCodeEnum.TENANT_MISMATCH) { baseController.validateAccess(null) }
    }

    // ================================ 跨租户守卫 → 中性 404 ================================

    @Test
    fun `tenant session revoke for membership of another tenant returns neutral MEMBERSHIP_NOT_FOUND`() {
        `when`(roleCheckService.isTenantAdmin()).thenReturn(true)
        `when`(membershipBaseService.getByUuid("m-cross")).thenReturn(
            membershipResp(uuid = "m-cross", internalTenantId = 201L, internalSpaceId = 301L)
        )
        `when`(tenantService.getTenantByCode("acme")).thenReturn(
            TenantResp(id = "tenant-uuid", internalId = 202L, code = "acme")
        )
        RequestContext.setTenantCode("acme")

        try {
            val exception = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
                tenantSessionController.revokeTenantSession("m-cross", "sess-1")
            }
            // 中性文案与「查不到」不可区分（防枚举），不带 membershipId/tenantCode
            assertEquals("成员关系不存在", exception.detail)
        } finally {
            RequestContext.clear()
        }

        verifyNoInteractions(redisTemplate)
    }

    @Test
    fun `external member disable for membership of another space returns neutral MEMBERSHIP_NOT_FOUND`() {
        `when`(spaceService.getByUuid("space-1")).thenReturn(
            SpaceResp(
                id = "space-1", internalId = 301L, code = "s1", name = "空间一",
                tenantId = null, description = null, status = 1, createdAt = "", updatedAt = ""
            )
        )
        `when`(membershipBaseService.getByUuid("m-x")).thenReturn(
            membershipResp(uuid = "m-x", internalTenantId = 201L, internalSpaceId = 999L)
        )

        val exception = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
            externalMemberController.disableExternalMember("space-1", "m-x")
        }
        assertEquals("成员关系不存在", exception.detail)

        // 守卫必须拦在破坏性操作之前（裸值验证：eq/any 匹配器会对非空 Kotlin 参数返回 null 触发 NPE）
        verify(membershipBaseService, never()).updateByUuid("m-x", null, 0)
    }

    // ================================ 「查不到」与守卫同码同形（防枚举，R18 审查补漏） ================================
    //
    // 守卫改中性文案后，「查不到」那一支若仍走 NoSuchElementException（通用 not_found + 回显 id），
    // 两支在外部仍可区分。以下用例钉死：同一端点上不存在的对象与别租户/别空间的对象响应完全一致。

    @Test
    fun `absent membership is indistinguishable from membership of another tenant on session revoke`() {
        `when`(roleCheckService.isTenantAdmin()).thenReturn(true)
        `when`(membershipBaseService.getByUuid("m-absent")).thenReturn(null)
        RequestContext.setTenantCode("acme")

        try {
            val absent = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
                tenantSessionController.revokeTenantSession("m-absent", "sess-1")
            }
            assertEquals("成员关系不存在", absent.detail)
        } finally {
            RequestContext.clear()
        }

        verifyNoInteractions(redisTemplate)
    }

    @Test
    fun `tenant session detail for membership of another tenant returns neutral MEMBERSHIP_NOT_FOUND`() {
        `when`(roleCheckService.isTenantAdmin()).thenReturn(true)
        `when`(membershipBaseService.getByUuid("m-cross")).thenReturn(
            membershipResp(uuid = "m-cross", internalTenantId = 201L, internalSpaceId = 301L)
        )
        `when`(tenantService.getTenantByCode("acme")).thenReturn(
            TenantResp(id = "tenant-uuid", internalId = 202L, code = "acme")
        )
        RequestContext.setTenantCode("acme")

        try {
            // 别租户的成员关系与不存在的成员关系响应完全一致
            val cross = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
                tenantSessionController.getTenantSessionDetail("m-cross", "sess-1")
            }
            assertEquals("成员关系不存在", cross.detail)
        } finally {
            RequestContext.clear()
        }

        verifyNoInteractions(redisTemplate)
    }

    @Test
    fun `absent external member is indistinguishable from membership of another space`() {
        `when`(spaceService.getByUuid("space-1")).thenReturn(
            SpaceResp(
                id = "space-1", internalId = 301L, code = "s1", name = "空间一",
                tenantId = null, description = null, status = 1, createdAt = "", updatedAt = ""
            )
        )
        `when`(membershipBaseService.getByUuid("m-absent")).thenReturn(null)

        val absent = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
            externalMemberController.disableExternalMember("space-1", "m-absent")
        }
        assertEquals("成员关系不存在", absent.detail)
    }

    @Test
    fun `position account in another space and absent position account are both neutral MEMBERSHIP_NOT_FOUND`() {
        `when`(spaceService.getByUuid("space-1")).thenReturn(
            SpaceResp(
                id = "space-1", internalId = 301L, code = "s1", name = "空间一",
                tenantId = null, description = null, status = 1, createdAt = "", updatedAt = ""
            )
        )
        `when`(membershipBaseService.getByUuid("m-x")).thenReturn(
            membershipResp(uuid = "m-x", internalTenantId = 201L, internalSpaceId = 999L)
        )
        `when`(membershipBaseService.getByUuid("m-absent")).thenReturn(null)
        val request = PositionTransferReq(toIdentityId = "identity-1")

        val cross = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
            positionAccountController.transferPositionAccount("space-1", "m-x", request)
        }
        assertEquals("岗位账号不存在", cross.detail)

        val absent = assertBusinessError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND) {
            positionAccountController.transferPositionAccount("space-1", "m-absent", request)
        }
        assertEquals("岗位账号不存在", absent.detail)
    }

    @Test
    fun `path space differing from caller context is an explicit ACCESS_DENIED by design`() {
        RequestContext.setSpaceId(301L)
        `when`(spaceRepository.findSpaceByUuid("space-2")).thenReturn(
            SpaceEntity(id = 302L, uuid = "space-2")
        )

        // 与成员/角色守卫不同：路径空间 id 与上下文空间 id 都是调用方自己提供的值，不查任何第三方
        // 资源，不构成存在性预言机——因此明确出 403 并说明两个值，而不是伪装成「查不到」
        val exception = assertBusinessError(ErrorCodeEnum.ACCESS_DENIED) {
            spaceMembershipController.resetPassword("space-2", "m-1", emptyMap())
        }
        assertEquals("URL中的空间ID与上下文不一致: pathSpaceId=space-2, contextSpaceId=301", exception.detail)
        verifyNoInteractions(membershipRepository)
    }

    // ================================ 请求字段校验 → VALIDATION_ERROR ================================

    @Test
    fun `reset password with missing or short newPassword fails VALIDATION_ERROR`() {
        RequestContext.setSpaceId(301L)
        `when`(spaceRepository.findSpaceByUuid("space-1")).thenReturn(
            SpaceEntity(id = 301L, uuid = "space-1")
        )
        `when`(membershipRepository.findMembershipByUuid("m-1")).thenReturn(
            MembershipEntity(id = 1L, uuid = "m-1", spaceId = 301L)
        )

        val missing = assertBusinessError(ErrorCodeEnum.VALIDATION_ERROR) {
            spaceMembershipController.resetPassword("space-1", "m-1", emptyMap())
        }
        assertEquals("新密码不能为空", missing.detail)

        val tooShort = assertBusinessError(ErrorCodeEnum.VALIDATION_ERROR) {
            spaceMembershipController.resetPassword("space-1", "m-1", mapOf("newPassword" to "123"))
        }
        assertEquals("密码长度必须在6-100字符之间", tooShort.detail)
    }
}
