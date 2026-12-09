package net.uiam.authn.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import net.uiam.authn.domain.dto.CreateApiKeyReq
import net.uiam.authn.service.IPersonalApiKeyService
import net.uiam.core.context.RequestContext
import net.uiam.core.context.UserContext
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.assertEquals

/**
 * [UserApiKeyAdminController] 管理员身份识别契约（R18 控制器裸异常换接）。
 *
 * 请求上下文里没有操作者身份（RequestContext.userId 缺失）→ `authentication_failed`
 * （401 problem+json）。回归保护：此前抛裸 IllegalStateException，统一错误出口无映射，
 * 落入 500 `internal`。
 */
@DisplayName("UserApiKeyAdminController - 管理员身份未识别")
class UserApiKeyAdminControllerAdminIdentityTest {

    private val personalApiKeyService = mock(IPersonalApiKeyService::class.java)

    private val controller = UserApiKeyAdminController(
        personalApiKeyService = personalApiKeyService,
        membershipRepository = mock(MembershipRepository::class.java)
    )

    @BeforeEach
    fun loginAsTenantAdminWithoutUserId() {
        // 有租户上下文（能过 UserContext.requireTenantId()），但上下文无操作者 userId
        UserContext.set(UserContext(tenantId = TENANT_ID))
    }

    @AfterEach
    fun cleanup() {
        UserContext.clear()
        RequestContext.clear()
    }

    @Test
    fun `上下文缺少操作者身份时以 authentication_failed 拒绝`() {
        // 新线程的 RequestContext 无 userId，无需额外清理即命中身份识别分支
        val ex = assertThrows<ProblemException> {
            controller.createUserApiKey(MEMBERSHIP_UUID, CreateApiKeyReq(name = "key"))
        }
        assertEquals("authentication_failed", ex.code)
    }

    private companion object {
        private const val TENANT_ID = 10L
        private const val MEMBERSHIP_UUID = "01972c34-7f9e-7a58-a887-888888888888"
    }
}
