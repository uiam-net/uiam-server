package net.uiam.authn.service.impl

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.data.redis.core.ValueOperations
import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.domain.req.PasswordResetConfirmReq
import net.uiam.authn.domain.req.UserRegisterReq
import net.uiam.authn.domain.resp.CredentialResp
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.space.ISpaceInvitationService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.system.ITenantQuotaService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 自助注册与密码重置空间回退链测试（Task 4, P1）。
 *
 * 覆盖：显式 space_code → "default" → "portal" → 租户首个活跃空间。
 */
class RegisterAndResetSpaceFallbackTest {

    private val tenantId = 1001L
    private val tenantCode = "acme"

    private val tenantService: ITenantBaseService = mock(ITenantBaseService::class.java)
    private val spaceService: ISpaceService = mock(ISpaceService::class.java)
    private val membershipBaseService: IMembershipBaseService = mock(IMembershipBaseService::class.java)
    private val membershipInternalService: IMembershipInternalService = mock(IMembershipInternalService::class.java)
    private val credentialBaseService: ICredentialBaseService = mock(ICredentialBaseService::class.java)
    private val captchaService: ICaptchaService = mock(ICaptchaService::class.java)
    private val spacePasswordPolicyService: ISpacePasswordPolicyService = mock(ISpacePasswordPolicyService::class.java)
    private val tenantQuotaService: ITenantQuotaService = mock(ITenantQuotaService::class.java)
    private val spaceFeatureService: ISpaceFeatureService = mock(ISpaceFeatureService::class.java)
    private val spaceInvitationService: ISpaceInvitationService = mock(ISpaceInvitationService::class.java)
    private val membershipFieldValuesService: IMembershipAttributeValuesService = mock(IMembershipAttributeValuesService::class.java)

    @Suppress("UNCHECKED_CAST")
    private val redisTemplate: RedisTemplate<String, Any> = mock(RedisTemplate::class.java) as RedisTemplate<String, Any>

    @Suppress("UNCHECKED_CAST")
    private val valueOps: ValueOperations<String, Any> = mock(ValueOperations::class.java) as ValueOperations<String, Any>

    private val registerService = RegisterServiceImpl(
        tenantService = tenantService,
        spaceService = spaceService,
        membershipBaseService = membershipBaseService,
        membershipInternalService = membershipInternalService,
        credentialBaseService = credentialBaseService,
        captchaService = captchaService,
        spacePasswordPolicyService = spacePasswordPolicyService,
        tenantQuotaService = tenantQuotaService,
        spaceFeatureService = spaceFeatureService,
        spaceInvitationService = spaceInvitationService,
        membershipFieldValuesService = membershipFieldValuesService,
    )

    private val passwordResetService = PasswordResetServiceImpl(
        tenantService = tenantService,
        spaceService = spaceService,
        membershipInternalService = membershipInternalService,
        credentialBaseService = credentialBaseService,
        captchaService = captchaService,
        spacePasswordPolicyService = spacePasswordPolicyService,
        redisTemplate = redisTemplate,
    )

    private fun space(internalId: Long, code: String, mode: String = "ciam", status: Int = 1) = SpaceResp(
        id = "space-$code-uuid",
        internalId = internalId,
        code = code,
        name = code,
        tenantId = "tenant-uuid",
        internalTenantId = tenantId,
        description = null,
        status = status,
        createdAt = "",
        updatedAt = "",
        mode = mode,
    )

    @BeforeEach
    fun setUp() {
        `when`(tenantService.getByCode(tenantCode)).thenReturn(
            TenantResp(id = "tenant-uuid", internalId = tenantId, code = tenantCode, name = "Acme", status = 1)
        )
        `when`(captchaService.verifyCaptcha(anyString(), anyString())).thenReturn(true)
        `when`(spacePasswordPolicyService.getPolicy(anyLong())).thenReturn(SpacePasswordPolicy.default())
        `when`(redisTemplate.opsForValue()).thenReturn(valueOps)
    }

    @Test
    fun `register falls back to portal space when tenant has no default space`() {
        val portalSpace = space(internalId = 502L, code = "portal", mode = "ciam")
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(spaceService.getByCode(tenantId, "portal")).thenReturn(portalSpace)
        `when`(
            membershipInternalService.createWithProfile(
                tenantId = tenantId,
                spaceId = 502L,
                username = "bob",
                email = "bob@acme.com",
                displayName = "bob",
                memberType = "member",
            )
        ).thenReturn(
            MembershipEntity(
                id = 701L,
                uuid = "0198c0de-0000-7000-8000-000000000701",
                tenantId = tenantId,
                spaceId = 502L,
                username = "bob",
            )
        )

        val resp = registerService.register(
            UserRegisterReq(
                tenantCode = tenantCode,
                username = "bob",
                password = "Password123",
                confirmPassword = "Password123",
                email = "bob@acme.com",
                captcha = "1234",
                captchaKey = "ckey",
            )
        )

        assertEquals("0198c0de-0000-7000-8000-000000000701", resp.userId)
        assertEquals("bob", resp.username)
    }

    @Test
    fun `confirmReset falls back to portal space when tenant has no default space`() {
        val portalSpace = space(internalId = 502L, code = "portal", mode = "ciam")
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(spaceService.getByCode(tenantId, "portal")).thenReturn(portalSpace)
        `when`(membershipInternalService.getByTenantAndEmail(tenantId, "bob@acme.com")).thenReturn(
            MembershipEntity(
                id = 701L,
                uuid = "0198c0de-0000-7000-8000-000000000701",
                tenantId = tenantId,
                spaceId = 502L,
                username = "bob",
                email = "bob@acme.com",
            )
        )
        `when`(valueOps.get("password:reset:attempts:701")).thenReturn(null)
        `when`(valueOps.get("password:reset:code:701")).thenReturn("ABC234")
        `when`(credentialBaseService.getByMembershipId(701L, "PASSWORD")).thenReturn(
            CredentialResp(
                id = "cred-uuid",
                internalId = 901L,
                membershipId = "0198c0de-0000-7000-8000-000000000701",
                internalMembershipId = 701L,
                tenantId = "tenant-uuid",
                internalTenantId = tenantId,
                scopeType = "TENANT",
                credentialType = "PASSWORD",
                identifier = "bob",
                isPrimary = true,
                expiresAt = null,
                lastUsedAt = null,
                status = 1,
                createdAt = null,
                updatedAt = null,
            )
        )

        val resp = passwordResetService.confirmReset(
            PasswordResetConfirmReq(
                tenantCode = tenantCode,
                account = "bob@acme.com",
                verificationCode = "ABC234",
                newPassword = "NewPassword123",
                confirmPassword = "NewPassword123",
            )
        )

        assertEquals(true, resp.success)
    }

    @Test
    fun `register and confirmReset fall back to first active space when neither default nor portal exists`() {
        val staffSpace = space(internalId = 503L, code = "staff", mode = "eiam")
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(spaceService.getByCode(tenantId, "portal")).thenReturn(null)
        `when`(spaceService.listByStatus(tenantId, "ACTIVE")).thenReturn(listOf(staffSpace))
        `when`(
            membershipInternalService.createWithProfile(
                tenantId = tenantId,
                spaceId = 503L,
                username = "carol",
                email = "carol@acme.com",
                displayName = "carol",
                memberType = "staff",
            )
        ).thenReturn(
            MembershipEntity(
                id = 702L,
                uuid = "0198c0de-0000-7000-8000-000000000702",
                tenantId = tenantId,
                spaceId = 503L,
                username = "carol",
            )
        )

        val regResp = registerService.register(
            UserRegisterReq(
                tenantCode = tenantCode,
                username = "carol",
                password = "Password123",
                confirmPassword = "Password123",
                email = "carol@acme.com",
                captcha = "1234",
                captchaKey = "ckey",
            )
        )
        assertEquals("0198c0de-0000-7000-8000-000000000702", regResp.userId)

        `when`(membershipInternalService.getByTenantAndEmail(tenantId, "carol@acme.com")).thenReturn(
            MembershipEntity(
                id = 702L,
                uuid = "0198c0de-0000-7000-8000-000000000702",
                tenantId = tenantId,
                spaceId = 503L,
                username = "carol",
                email = "carol@acme.com",
            )
        )
        `when`(valueOps.get("password:reset:attempts:702")).thenReturn(null)
        `when`(valueOps.get("password:reset:code:702")).thenReturn("XYZ789")
        `when`(credentialBaseService.getByMembershipId(702L, "PASSWORD")).thenReturn(null)

        val resetResp = passwordResetService.confirmReset(
            PasswordResetConfirmReq(
                tenantCode = tenantCode,
                account = "carol@acme.com",
                verificationCode = "XYZ789",
                newPassword = "NewPassword123",
                confirmPassword = "NewPassword123",
            )
        )
        assertEquals(true, resetResp.success)
    }

    @Test
    fun `register throws SPACE_NOT_FOUND when tenant has no active spaces`() {
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(null)
        `when`(spaceService.getByCode(tenantId, "portal")).thenReturn(null)
        `when`(spaceService.listByStatus(tenantId, "ACTIVE")).thenReturn(emptyList())

        val ex = assertThrows<ProblemException> {
            registerService.register(
                UserRegisterReq(
                    tenantCode = tenantCode,
                    username = "dave",
                    password = "Password123",
                    confirmPassword = "Password123",
                    email = "dave@acme.com",
                    captcha = "1234",
                    captchaKey = "ckey",
                )
            )
        }
        assertEquals(ErrorCodeEnum.SPACE_NOT_FOUND.problemCode, ex.code)
    }

    @Test
    fun `register and confirmReset honor explicit spaceCode before default and portal`() {
        val defaultSpace = space(internalId = 501L, code = "default", mode = "ciam")
        val vipSpace = space(internalId = 504L, code = "vip", mode = "ciam")
        `when`(spaceService.getByCode(tenantId, "vip")).thenReturn(vipSpace)
        `when`(spaceService.getByCode(tenantId, "default")).thenReturn(defaultSpace)
        `when`(
            membershipInternalService.createWithProfile(
                tenantId = tenantId,
                spaceId = 504L,
                username = "erin",
                email = "erin@acme.com",
                displayName = "erin",
                memberType = "member",
            )
        ).thenReturn(
            MembershipEntity(
                id = 703L,
                uuid = "0198c0de-0000-7000-8000-000000000703",
                tenantId = tenantId,
                spaceId = 504L,
                username = "erin",
            )
        )

        val regResp = registerService.register(
            UserRegisterReq(
                tenantCode = tenantCode,
                username = "erin",
                password = "Password123",
                confirmPassword = "Password123",
                email = "erin@acme.com",
                captcha = "1234",
                captchaKey = "ckey",
                spaceCode = "vip",
            )
        )
        assertEquals("0198c0de-0000-7000-8000-000000000703", regResp.userId)

        `when`(membershipInternalService.getByTenantAndEmail(tenantId, "erin@acme.com")).thenReturn(
            MembershipEntity(
                id = 703L,
                uuid = "0198c0de-0000-7000-8000-000000000703",
                tenantId = tenantId,
                spaceId = 504L,
                username = "erin",
                email = "erin@acme.com",
            )
        )
        `when`(valueOps.get("password:reset:attempts:703")).thenReturn(null)
        `when`(valueOps.get("password:reset:code:703")).thenReturn("VIP999")
        `when`(credentialBaseService.getByMembershipId(703L, "PASSWORD")).thenReturn(null)

        val resetResp = passwordResetService.confirmReset(
            PasswordResetConfirmReq(
                tenantCode = tenantCode,
                account = "erin@acme.com",
                verificationCode = "VIP999",
                newPassword = "NewPassword123",
                confirmPassword = "NewPassword123",
                spaceCode = "vip",
            )
        )
        assertEquals(true, resetResp.success)
    }
}
