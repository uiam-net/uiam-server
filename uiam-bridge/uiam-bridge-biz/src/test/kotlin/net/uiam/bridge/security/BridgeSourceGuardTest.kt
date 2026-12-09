package net.uiam.bridge.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.jwt.Jwt
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import net.uiam.bridge.repository.BridgeSidecarApplicationRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import kotlin.test.AfterTest

/**
 * BridgeSourceGuard fail-closed 守卫单测：
 *
 * - 绑定的 Sidecar M2M Token（client_id/tenant_id claim 与源行匹配）放行并返回源实体；
 * - 其余一切拒绝路径（client_id 不匹配 / 租户不匹配 / 无 machine claim / 源停用 /
 *   非侧car类型 / 缺应用绑定 / 应用行不存在 / 无认证主体）一律 `bridge_source_forbidden`；
 * - 仅未知源 uuid 走 `identity_source_not_found`（404）。
 *
 * @author UIAM Team
 */
class BridgeSourceGuardTest {

    private val identitySourceRepository = mock(IdentitySourceRepository::class.java)
    private val sidecarApplicationRepository = mock(BridgeSidecarApplicationRepository::class.java)

    private val guard = BridgeSourceGuard(identitySourceRepository, sidecarApplicationRepository)

    @AfterTest
    fun cleanup() {
        SecurityContextHolder.clearContext()
    }

    /** machine token（claims: client_id + tenant_id + sub）挂到 SecurityContext。 */
    private fun givenToken(clientId: String?, azp: String? = null, tenantId: String? = "1") {
        val builder = Jwt.withTokenValue("t").header("alg", "RS256")
        clientId?.let { builder.claim("client_id", it) }
        azp?.let { builder.claim("azp", it) }
        tenantId?.let { builder.claim("tenant_id", it) }
        // JWT 至少要有一个 claim；sub 保证无 client_id/tenant_id 时 token 仍合法
        builder.claim("sub", "machine-subject")
        SecurityContextHolder.getContext().authentication = JwtAuthenticationToken(builder.build(), emptyList())
    }

    /** 绑定就绪的 sidecar 源（tenant 1 / 应用 77 / 启用）。 */
    private fun boundSource(
        type: String = IdentitySourceRepository.SOURCE_TYPE_SIDECAR,
        status: Int = 1,
        tenantId: Long = 1L,
        applicationId: Long? = 77L,
    ) = IdentitySourceEntity(
        id = 1L,
        uuid = "01980000-0000-7000-8000-00000000aa01",
        tenantId = tenantId,
        name = "老 ERP",
        code = "legacy-erp",
        type = type,
        status = status,
        sidecarApplicationId = applicationId,
    )

    private fun stubSource(source: IdentitySourceEntity?) {
        `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenReturn(source)
    }

    @Test
    fun `bound application token returns the source`() {
        givenToken(clientId = "c-sidecar", tenantId = "1")
        val source = boundSource()
        stubSource(source)
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        assertSame(source, guard.requireBound("src-uuid-1"))
    }

    @Test
    fun `SCIM accepts only its own source type and application`() {
        givenToken(clientId = "c-scim")
        val source = boundSource(type = "scim")
        stubSource(source)
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-scim")

        assertSame(source, guard.requireScimSource("src-uuid-1"))
        assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }

        stubSource(boundSource())
        assertThrows<ProblemException> { guard.requireScimSource("src-uuid-1") }

        stubSource(source)
        givenToken(clientId = "c-scim", tenantId = "2")
        assertThrows<ProblemException> { guard.requireScimSource("src-uuid-1") }
    }

    @Test
    fun `azp claim is accepted when client_id is absent`() {
        givenToken(clientId = null, azp = "c-sidecar", tenantId = "1")
        stubSource(boundSource())
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        assertEquals("01980000-0000-7000-8000-00000000aa01", guard.requireBound("src-uuid-1").uuid)
    }

    @Test
    fun `token of another application is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar")
        stubSource(boundSource())
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-someone-else")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `token of another tenant is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar", tenantId = "2")
        stubSource(boundSource(tenantId = 1L))
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `human token without client_id is rejected with bridge_source_forbidden`() {
        givenToken(clientId = null, azp = null, tenantId = "1")
        stubSource(boundSource())
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `disabled source is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar")
        stubSource(boundSource(status = 0))
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `non sidecar source is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar")
        stubSource(boundSource(type = "ldap"))
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `source without sidecar application binding is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar")
        stubSource(boundSource(applicationId = null))

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `missing sidecar application row is rejected with bridge_source_forbidden`() {
        givenToken(clientId = "c-sidecar")
        stubSource(boundSource())
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn(null)

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `missing authentication is rejected with bridge_source_forbidden`() {
        SecurityContextHolder.clearContext()
        stubSource(boundSource())
        `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

        val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
        assertEquals("bridge_source_forbidden", ex.code)
    }

    @Test
    fun `unknown source uuid is rejected with identity_source_not_found`() {
        givenToken(clientId = "c-sidecar")
        stubSource(null)

        val ex = assertThrows<ProblemException> { guard.requireBound("nope") }
        assertEquals("identity_source_not_found", ex.code)
    }

    /**
     * 跨租户负例的守卫前提：源查询必须在「无租户 id」上下文中执行。
     *
     * Task 12 E2E 实证（run 5）：KEY_BYPASS_TENANT_FILTER 只约束 DETECT 监听器，
     * andTenantIdIfScoped 构建期读的是 RequestContext.getTenantId()——跨租户请求
     * （JWT 租户 B）查 A 租户源时若租户谓词在，作用域查找返回空 → 走错出口
     * 404 identity_source_not_found，而非本类契约的 403 bridge_source_forbidden。
     * 本用例用 thenAnswer 捕获仓库调用瞬间的租户上下文钉住该行为。
     */
    @Test
    fun `source lookup runs with tenantless context and restores the caller tenant afterwards`() {
        try {
            RequestContext.setTenant(2L, "tenant-b")
            givenToken(clientId = "c-sidecar", tenantId = "2")
            var tenantIdSeenByRepo: Long? = -1L
            `when`(identitySourceRepository.findByUuid("src-uuid-1")).thenAnswer {
                tenantIdSeenByRepo = RequestContext.getTenantId()
                boundSource(tenantId = 1L)
            }
            `when`(sidecarApplicationRepository.findClientIdById(77L)).thenReturn("c-sidecar")

            val ex = assertThrows<ProblemException> { guard.requireBound("src-uuid-1") }
            assertEquals("bridge_source_forbidden", ex.code)
            assertEquals(null, tenantIdSeenByRepo, "守卫内源查询不得携带请求租户谓词")
            assertEquals(2L, RequestContext.getTenantId(), "守卫返回后请求租户身份应已恢复")
        } finally {
            RequestContext.clear()
        }
    }
}
