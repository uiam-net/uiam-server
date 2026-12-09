package net.uiam.core.controller.tenant

import org.junit.jupiter.api.Test
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import org.springframework.http.MediaType
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post
import org.springframework.test.web.servlet.setup.MockMvcBuilders
import net.uiam.authn.domain.resp.CredentialResp
import net.uiam.authn.domain.resp.OneTimePasswordResp
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IOneTimePasswordService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.UiamProblemCodes
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.attribute.MemberTagSuggestionService
import net.uiam.core.service.authz.IUserRoleQueryService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.identity.impl.UserBatchImportService
import net.uiam.core.service.impl.OffboardingChecklistService
import net.uiam.core.search.MembershipAttributeRsqlSpecs
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice
import tools.jackson.databind.json.JsonMapper
import java.time.OffsetDateTime
import kotlin.test.AfterTest
import kotlin.test.assertEquals

/**
 * TenantUserController 一次性密码签发（D2）与管理员重置密码新建凭证（D8）契约测试。
 *
 * - `POST /admv1/users/{uuid}/one-time-passwords` → 201 `{password, expires_at}`
 *   （snake_case wire；明文只在响应出现一次，签发经 IOneTimePasswordService）；
 * - `POST /admv1/users/{uuid}/reset-password`：成员无密码凭证行时新建（不再 404），
 *   有凭证行时仍走 updatePassword 漏斗（D7 清标记）；两支同口径强度校验——弱口令
 *   （bean validation 只拦长度）在新建分支同样 400 `password_policy_violation`。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class TenantUserControllerOneTimePasswordTest {

    private val membershipRepository = mock(MembershipRepository::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)
    private val credentialBaseService = mock(ICredentialBaseService::class.java)
    private val oneTimePasswordService = mock(IOneTimePasswordService::class.java)

    private val mapper = JsonMapper.builder().build()

    /** 与线上一致的 mapper（application.yml 全局 SNAKE_CASE）——wire 键名断言用 */
    private val wireMapper = JsonMapper.builder()
        .addModule(tools.jackson.module.kotlin.KotlinModule.Builder().build())
        .propertyNamingStrategy(tools.jackson.databind.PropertyNamingStrategies.SNAKE_CASE)
        .build()

    private val controller = TenantUserController(
        membershipRepository = membershipRepository,
        membershipBaseService = membershipBaseService,
        membershipInternalService = mock(IMembershipInternalService::class.java),
        userBatchImportService = mock(UserBatchImportService::class.java),
        tenantRepository = mock(TenantRepository::class.java),
        spaceRepository = mock(SpaceRepository::class.java),
        credentialBaseService = credentialBaseService,
        oneTimePasswordService = oneTimePasswordService,
        userRoleQueryService = mock(IUserRoleQueryService::class.java),
        fieldValuesService = mock(IMembershipAttributeValuesService::class.java),
        memberTagSuggestionService = mock(MemberTagSuggestionService::class.java),
        offboardingChecklistService = mock(OffboardingChecklistService::class.java),
        membershipAttributeRsqlSpecs = mock(MembershipAttributeRsqlSpecs::class.java),
    )

    private val mockMvc = MockMvcBuilders.standaloneSetup(controller)
        .setControllerAdvice(UniExceptionControllerAdvice())
        .build()

    init {
        // standalone MockMvc 无容器装配：ProblemRegistry 显式全量注册（幂等），
        // 否则 PASSWORD_POLICY_VIOLATION 等 ProblemException 经 advice 落 502
        UiamProblemCodes.registerAll()
    }

    @AfterTest
    fun cleanup() {
        RequestContext.clear()
    }

    /** 目标成员（membership uuid "m-1"，租户 200），操作者 = 成员 99（uuid member-uuid-99） */
    private fun stubMemberAndOperator() {
        `when`(membershipRepository.findMembershipByUuid("m-1")).thenReturn(
            MembershipEntity(
                id = 10L,
                uuid = "m-1",
                tenantId = 200L,
                username = "alice",
                status = MembershipEntity.STATUS_ACTIVE,
            )
        )
        `when`(membershipBaseService.getById(99L)).thenReturn(
            MembershipResp(
                id = "member-uuid-99",
                tenantId = "200",
                spaceId = null,
                username = "hr-operator",
                memberType = "STANDARD",
                status = 1,
                isPrimary = true,
                createdAt = null,
                updatedAt = null,
            )
        )
        RequestContext.setTenant(200L, "acme")
        RequestContext.setUserId(99L)
    }

    @Test
    fun `issue one-time password answers 201 with password and expires_at`() {
        stubMemberAndOperator()
        `when`(
            oneTimePasswordService.issueForMembership(membershipId = 10L, tenantId = 200L, identifier = "alice", issuedByMembershipUuid = "member-uuid-99")
        ).thenReturn(
            OneTimePasswordResp(password = "Issued#Once#16xx", expiresAt = OffsetDateTime.parse("2026-12-08T08:00:00Z"))
        )

        // 201 状态：standalone MockMvc 应用方法级 @ResponseStatus(CREATED)
        val result = try {
            mockMvc.perform(post("/admv1/users/{id}/one-time-passwords", "m-1")).andReturn()
        } finally {
            RequestContext.clear()
        }
        assertEquals(201, result.response.status, "D2：签发必须 201")

        // wire 形状：与线上一致的 SNAKE_CASE mapper 序列化控制器返回值
        //（standalone MockMvc 的转换器不带全局命名策略，键名断言用直接序列化，同
        // SpaceControllerResponseNamingTest 先例）
        RequestContext.setTenant(200L, "acme")
        RequestContext.setUserId(99L)
        val bodyJson = try {
            wireMapper.writeValueAsString(controller.issueOneTimePassword("m-1"))
        } finally {
            RequestContext.clear()
        }
        val body = wireMapper.readValue(bodyJson, Map::class.java)
        assertEquals(setOf("password", "expires_at"), body.keys.toSet(), "201 响应必须恰好携带 password/expires_at: ${body.keys}")
        assertEquals("Issued#Once#16xx", body["password"])
        assertEquals("2026-12-08T08:00:00Z", body["expires_at"])
    }

    @Test
    fun `reset-password creates the credential when the member has none`() {
        stubMemberAndOperator()
        `when`(credentialBaseService.getByMembershipId(10L, "PASSWORD")).thenReturn(null)

        val result = try {
            mockMvc.perform(
                post("/admv1/users/{id}/reset-password", "m-1")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("""{"new_password":"Brand#New#Passw0rd!"}""")
            ).andReturn()
        } finally {
            RequestContext.clear()
        }

        assertEquals(200, result.response.status, "D8：无凭证行重置应成功（不再 404）")
        verify(credentialBaseService).createPasswordCredentialForMembership(
            membershipId = 10L,
            tenantId = 200L,
            identifier = "alice",
            password = "Brand#New#Passw0rd!",
        )
        verify(credentialBaseService, never()).updatePassword(anyString(), anyString())
    }

    @Test
    fun `reset-password keeps the update funnel when a credential row exists`() {
        stubMemberAndOperator()
        `when`(credentialBaseService.getByMembershipId(10L, "PASSWORD")).thenReturn(
            CredentialResp(
                id = "cred-uuid-400",
                internalId = 400L,
                membershipId = null,
                tenantId = null,
                scopeType = null,
                credentialType = "PASSWORD",
                identifier = null,
                isPrimary = null,
                expiresAt = null,
                lastUsedAt = null,
                status = null,
                createdAt = null,
                updatedAt = null,
            )
        )

        val result = try {
            mockMvc.perform(
                post("/admv1/users/{id}/reset-password", "m-1")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("""{"new_password":"Brand#New#Passw0rd!"}""")
            ).andReturn()
        } finally {
            RequestContext.clear()
        }

        assertEquals(200, result.response.status)
        verify(credentialBaseService).updatePassword("cred-uuid-400", "Brand#New#Passw0rd!")
        verify(credentialBaseService, never()).createPasswordCredentialForMembership(
            anyLong(), anyLong(), anyString(), any(),
        )
    }

    @Test
    fun `reset-password refuses a weak password on the create branch with the update branch problem code`() {
        stubMemberAndOperator()
        // 无凭证行 → 走 D8 新建分支；Bean Validation 只拦长度 <6，"aaaaaa" 能进到控制器体，
        // 必须被与 updatePassword 同口径的强度校验拒掉（评审补强）
        `when`(credentialBaseService.getByMembershipId(10L, "PASSWORD")).thenReturn(null)

        val result = try {
            mockMvc.perform(
                post("/admv1/users/{id}/reset-password", "m-1")
                    .contentType(MediaType.APPLICATION_JSON)
                    .content("""{"new_password":"aaaaaa"}""")
            ).andReturn()
        } finally {
            RequestContext.clear()
        }

        assertEquals(400, result.response.status, "弱口令必须 400（两支同口径强度校验）")
        assertEquals(
            "application/problem+json",
            result.response.contentType,
            "业务失败必须走 problem+json 唯一出口",
        )
        val body = mapper.readValue(result.response.contentAsString, Map::class.java)
        assertEquals("password_policy_violation", body["code"], "问题码必须与 updatePassword 分支一致")
        verify(credentialBaseService, never()).createPasswordCredentialForMembership(
            anyLong(), anyLong(), anyString(), any(),
        )
        verify(credentialBaseService, never()).updatePassword(anyString(), anyString())
    }
}
