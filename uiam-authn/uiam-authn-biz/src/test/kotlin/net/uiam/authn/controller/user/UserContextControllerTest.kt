package net.uiam.authn.controller.user

import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.ArgumentCaptor
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verify
import net.uiam.authn.domain.req.SwitchContextReq
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.ITokenService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [UserContextController] 单元测试（uuid 契约版）。
 *
 * 验证：
 * - listTenants 按租户去重，返回租户 uuid；
 * - listSpaces 按路径租户 uuid 与 identity membership 过滤，返回空间 uuid；
 * - getCurrentContext 返回 tenant/space/identity Ref 小对象 + membership uuid；
 * - switchContext：无 membership → 403；membership 禁用 → 403；成功 → 返回新 token + uuid 上下文。
 */
class UserContextControllerTest {

    // R6：problem 码表注册（模块单测无 Spring 装配，幂等注册保证 statusForCode 可用）
    companion object {
        init {
            UiamProblemCodes.registerAll()
        }
    }

    private val currentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val tenantRepository: TenantRepository = mock(TenantRepository::class.java)
    private val spaceRepository: SpaceRepository = mock(SpaceRepository::class.java)
    private val identityRepository: IdentityRepository = mock(IdentityRepository::class.java)
    private val tokenService: ITokenService = mock(ITokenService::class.java)

    private val controller = UserContextController(
        currentUserHelper = currentUserHelper,
        membershipRepository = membershipRepository,
        tenantRepository = tenantRepository,
        spaceRepository = spaceRepository,
        identityRepository = identityRepository,
        tokenService = tokenService,
    )

    private val ctx = UserCurrentContext(
        membershipId = 100L, identityId = 200L, tenantId = 10L, spaceId = 30L
    )

    private fun stubContext() {
        `when`(currentUserHelper.getCurrentUserContext()).thenReturn(ctx)
    }

    private fun membership(
        id: Long,
        tenantId: Long,
        spaceId: Long,
        isPrimary: Boolean = false,
        status: Int = MembershipEntity.STATUS_ACTIVE,
        username: String = "u-$id",
        email: String? = null,
        phone: String? = null,
        identityId: Long = ctx.identityId,
    ) = MembershipEntity(
        id = id,
        uuid = "mu-$id",
        tenantId = tenantId,
        spaceId = spaceId,
        isPrimary = isPrimary,
        status = status,
        username = username,
        email = email,
        phone = phone,
        identityId = identityId,
    )

    private fun tenant(id: Long, code: String, name: String, status: Int = 1) = TenantEntity(
        id = id, uuid = "tu-$id", code = code, name = name, status = status
    )

    private fun space(id: Long, code: String, name: String) = SpaceEntity(
        id = id, uuid = "su-$id", code = code, name = name, tier = "tenant"
    )

    private fun identity(id: Long) = IdentityEntity(
        id = id, uuid = "iu-$id"
    )

    // ================================ listTenants ================================

    @Test
    fun `listTenants aggregates by natural keys and dedups by tenant`() {
        stubContext()
        // D1：数据源为当前 membership 的自然键（username）跨租户聚合——
        // tenant 10 两条 membership（不同 space）、tenant 20 一条（另一 identity）→ 去重后 2 个租户
        `when`(membershipRepository.findMembershipById(ctx.membershipId)).thenReturn(
            membership(100L, tenantId = 10L, spaceId = 30L, isPrimary = true, username = "alice")
        )
        `when`(membershipRepository.listMembershipsByUsername("alice")).thenReturn(
            listOf(
                membership(100L, tenantId = 10L, spaceId = 30L, isPrimary = true, username = "alice"),
                membership(101L, tenantId = 10L, spaceId = 31L, username = "alice"),
                membership(102L, tenantId = 20L, spaceId = 40L, username = "alice", identityId = 999L),
            )
        )
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(tenantRepository.findTenantById(20L)).thenReturn(tenant(20L, "globex", "Globex"))

        val result = controller.listTenants()

        assertEquals(2, result.data.size)
        val byUuid = result.data.associateBy { it.uuid }
        assertTrue(byUuid.containsKey("tu-10"))
        assertTrue(byUuid.containsKey("tu-20"))

        val acme = byUuid.getValue("tu-10")
        assertEquals("acme", acme.tenantCode)
        assertEquals("Acme", acme.tenantName)
        assertTrue(acme.isPrimary) // tenant 10 下有 isPrimary membership
        assertEquals("FULL", acme.accessLevel)

        val globex = byUuid.getValue("tu-20")
        assertEquals("globex", globex.tenantCode)
        assertEquals(false, globex.isPrimary)
    }

    @Test
    fun `listTenants isPrimary false when no primary membership in tenant`() {
        stubContext()
        `when`(membershipRepository.findMembershipById(ctx.membershipId)).thenReturn(
            membership(100L, tenantId = 10L, spaceId = 30L, isPrimary = false, username = "alice")
        )
        `when`(membershipRepository.listMembershipsByUsername("alice")).thenReturn(
            listOf(membership(100L, tenantId = 10L, spaceId = 30L, isPrimary = false, username = "alice"))
        )
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(10L, "acme", "Acme"))

        val result = controller.listTenants()

        assertEquals(1, result.data.size)
        assertEquals(false, result.data.first().isPrimary)
    }

    @Test
    fun `listTenants merges email and phone hits, skips inactive rows and disabled tenants`() {
        stubContext()
        // 当前 membership 三键齐备：username 只命中本租户，email 命中停用租户，phone 命中另一租户
        `when`(membershipRepository.findMembershipById(ctx.membershipId)).thenReturn(
            membership(
                100L, tenantId = 10L, spaceId = 30L, username = "alice",
                email = "alice@x.com", phone = "13800000000"
            )
        )
        `when`(membershipRepository.listMembershipsByUsername("alice")).thenReturn(
            listOf(membership(100L, tenantId = 10L, spaceId = 30L, username = "alice"))
        )
        `when`(membershipRepository.listMembershipsByEmail("alice@x.com")).thenReturn(
            listOf(membership(110L, tenantId = 30L, spaceId = 50L, username = "alice@x.com"))
        )
        `when`(membershipRepository.listMembershipsByPhone("13800000000")).thenReturn(
            listOf(
                // 手机号命中另一租户（D1：另一条 identity 的 membership）
                membership(120L, tenantId = 40L, spaceId = 60L, username = "13800000000", identityId = 888L),
                // 禁用行不参与聚合
                membership(121L, tenantId = 20L, spaceId = 45L, status = MembershipEntity.STATUS_DISABLED),
            )
        )
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(tenantRepository.findTenantById(30L)).thenReturn(tenant(30L, "dead", "Dead", status = 0))
        `when`(tenantRepository.findTenantById(40L)).thenReturn(tenant(40L, "initech", "Initech"))

        val result = controller.listTenants()

        val uuids = result.data.map { it.uuid }.toSet()
        assertEquals(setOf("tu-10", "tu-40"), uuids)
    }

    // ================================ listSpaces ================================

    @Test
    fun `listSpaces filters to path tenant uuid and dedups by space`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-10")).thenReturn(tenant(10L, "acme", "Acme"))
        // identity 在 tenant 10 下有 space 30/31，在 tenant 20 下有 space 40
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(
                membership(100L, tenantId = 10L, spaceId = 30L),
                membership(101L, tenantId = 10L, spaceId = 31L),
                membership(102L, tenantId = 10L, spaceId = 31L), // 同 space 重复 membership
                membership(103L, tenantId = 20L, spaceId = 40L), // 不同租户，应被过滤掉
            )
        )
        `when`(spaceRepository.findSpaceById(30L)).thenReturn(space(30L, "s-30", "Space 30"))
        `when`(spaceRepository.findSpaceById(31L)).thenReturn(space(31L, "s-31", "Space 31"))

        val result = controller.listSpaces("tu-10")

        val spaceUuids = result.data.map { it.uuid }
        assertEquals(setOf("su-30", "su-31"), spaceUuids.toSet())
        assertTrue(!spaceUuids.contains("su-40")) // 跨租户的不返回
        val s31 = result.data.first { it.uuid == "su-31" }
        assertEquals("s-31", s31.spaceCode)
        assertEquals("Space 31", s31.spaceName)
    }

    @Test
    fun `listSpaces returns empty when identity has no membership in that tenant`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-10")).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(membership(100L, tenantId = 20L, spaceId = 40L))
        )

        val result = controller.listSpaces("tu-10")

        assertTrue(result.data.isEmpty())
    }

    // ================================ getCurrentContext ================================

    @Test
    fun `getCurrentContext returns tenant space identity refs and membership uuid`() {
        stubContext()
        `when`(membershipRepository.findMembershipById(ctx.membershipId)).thenReturn(
            membership(100L, tenantId = 10L, spaceId = 30L, username = "alice")
        )
        `when`(tenantRepository.findTenantById(10L)).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(spaceRepository.findSpaceById(30L)).thenReturn(space(30L, "s-30", "Space 30"))
        `when`(identityRepository.findIdentityById(ctx.identityId)).thenReturn(identity(200L))

        val resp = controller.getCurrentContext()

        assertEquals("tu-10", resp.tenant.uuid)
        assertEquals("acme", resp.tenant.code)
        assertEquals("Acme", resp.tenant.name)
        assertEquals("su-30", resp.space.uuid)
        assertEquals("s-30", resp.space.code)
        assertEquals("Space 30", resp.space.name)
        assertEquals("iu-200", resp.identity.uuid)
        assertEquals("alice", resp.identity.username)
        assertEquals("mu-100", resp.membershipId)
    }

    // ================================ switchContext ================================

    @Test
    fun `switchContext throws when target tenant uuid not found`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-999")).thenReturn(null)

        val ex = assertThrows(ProblemException::class.java) {
            controller.switchContext(SwitchContextReq(tenantId = "tu-999", spaceId = "su-888"))
        }
        // TENANT_NOT_FOUND
        assertEquals(ErrorCodeEnum.TENANT_NOT_FOUND.problemCode, ex.code)
        verify(tokenService, org.mockito.Mockito.never()).generateToken(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
        )
    }

    @Test
    fun `switchContext throws 403 when no membership for identity in target tenant_space`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-10")).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(spaceRepository.findSpaceByUuid("su-30")).thenReturn(space(30L, "s-30", "Space 30"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(emptyList())

        val ex = assertThrows(ProblemException::class.java) {
            controller.switchContext(SwitchContextReq(tenantId = "tu-10", spaceId = "su-30"))
        }
        // ACCESS_DENIED
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        assertEquals(403, ProblemRegistry.statusForCode(ex.code))
        // 未做任何 token 重签
        verify(tokenService, org.mockito.Mockito.never()).generateToken(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
        )
    }

    @Test
    fun `switchContext throws 403 and mints no token when switching to another identity_s membership`() {
        stubContext()
        // 我的 identity 只在 (tenant 10, space 30) 有 membership；攻击目标 (tenant 20, space 40) 均可解析。
        `when`(tenantRepository.findTenantByUuid("tu-20")).thenReturn(tenant(20L, "globex", "Globex"))
        `when`(spaceRepository.findSpaceByUuid("su-40")).thenReturn(space(40L, "s-40", "Space 40"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(membership(100L, tenantId = 10L, spaceId = 30L))
        )

        val ex = assertThrows(ProblemException::class.java) {
            controller.switchContext(SwitchContextReq(tenantId = "tu-20", spaceId = "su-40"))
        }
        // ACCESS_DENIED
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)
        assertEquals(403, ProblemRegistry.statusForCode(ex.code))
        // 关键：不得发生任何 token 重签
        verify(tokenService, org.mockito.Mockito.never()).generateToken(
            org.mockito.ArgumentMatchers.anyLong(),
            org.mockito.ArgumentMatchers.anyString(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
            org.mockito.ArgumentMatchers.any(),
        )
    }

    @Test
    fun `switchContext throws 403 when target membership is disabled`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-10")).thenReturn(tenant(10L, "acme", "Acme"))
        `when`(spaceRepository.findSpaceByUuid("su-30")).thenReturn(space(30L, "s-30", "Space 30"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(
                membership(
                    100L, tenantId = 10L, spaceId = 30L,
                    status = MembershipEntity.STATUS_DISABLED
                )
            )
        )

        val ex = assertThrows(ProblemException::class.java) {
            controller.switchContext(SwitchContextReq(tenantId = "tu-10", spaceId = "su-30"))
        }
        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code) // ACCESS_DENIED
        assertEquals(403, ProblemRegistry.statusForCode(ex.code))
    }

    @Test
    fun `switchContext success reissues token and returns uuid membership context`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-20")).thenReturn(tenant(20L, "globex", "Globex"))
        `when`(spaceRepository.findSpaceByUuid("su-40")).thenReturn(space(40L, "s-40", "Space 40"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(
                membership(100L, tenantId = 10L, spaceId = 30L),
                membership(102L, tenantId = 20L, spaceId = 40L),
            )
        )
        val minted = AuthTokenResp(
            accessToken = "new-access-token",
            refreshToken = "new-refresh-token",
            tokenType = "Bearer",
            expiresIn = 7200L,
        )
        // 用全 any() 匹配 stub（不夹带字面值），保证无论 controller 传什么 clientId 都能命中桩；
        // 真正的 clientId 断言交给下方的 argumentCaptor，避免桩用字面值掩盖回退到默认值 "social-client" 的 bug。
        `when`(
            tokenService.generateToken(
                userId = org.mockito.ArgumentMatchers.anyLong(),
                username = org.mockito.ArgumentMatchers.anyString(),
                tenantCode = org.mockito.ArgumentMatchers.any(),
                tenantId = org.mockito.ArgumentMatchers.any(),
                tenantName = org.mockito.ArgumentMatchers.any(),
                clientId = org.mockito.ArgumentMatchers.any(),
                scopes = org.mockito.ArgumentMatchers.any(),
                extraClaims = org.mockito.ArgumentMatchers.any(),
            )
        ).thenReturn(minted)

        val result = controller.switchContext(SwitchContextReq(tenantId = "tu-20", spaceId = "su-40"))

        assertEquals("new-access-token", result.accessToken)
        assertEquals("new-refresh-token", result.refreshToken)
        assertEquals("Bearer", result.tokenType)
        assertEquals(7200L, result.expiresIn)
        assertEquals("mu-102", result.membershipId)
        assertEquals("tu-20", result.tenantId)
        assertEquals("su-40", result.spaceId)

        // 关键回归断言：捕获实际传入的 clientId，必须为 "{tenantCode}-login-client"，
        // 而不是未种子过的默认值 "social-client"（否则生产会抛 Client not found → 500）。
        val clientIdCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(tokenService).generateToken(
            userId = org.mockito.ArgumentMatchers.anyLong(),
            username = org.mockito.ArgumentMatchers.anyString(),
            tenantCode = org.mockito.ArgumentMatchers.any(),
            tenantId = org.mockito.ArgumentMatchers.any(),
            tenantName = org.mockito.ArgumentMatchers.any(),
            clientId = clientIdCaptor.capture(),
            scopes = org.mockito.ArgumentMatchers.any(),
            extraClaims = org.mockito.ArgumentMatchers.any(),
        )
        assertEquals("globex-login-client", clientIdCaptor.value)
    }

    @Test
    fun `switchContext success includes null refresh token when token service omits it`() {
        stubContext()
        `when`(tenantRepository.findTenantByUuid("tu-20")).thenReturn(tenant(20L, "globex", "Globex"))
        `when`(spaceRepository.findSpaceByUuid("su-40")).thenReturn(space(40L, "s-40", "Space 40"))
        `when`(membershipRepository.listMembershipsByIdentity(ctx.identityId)).thenReturn(
            listOf(membership(102L, tenantId = 20L, spaceId = 40L))
        )
        `when`(
            tokenService.generateToken(
                userId = org.mockito.ArgumentMatchers.anyLong(),
                username = org.mockito.ArgumentMatchers.anyString(),
                tenantCode = org.mockito.ArgumentMatchers.any(),
                tenantId = org.mockito.ArgumentMatchers.any(),
                tenantName = org.mockito.ArgumentMatchers.any(),
                clientId = org.mockito.ArgumentMatchers.any(),
                scopes = org.mockito.ArgumentMatchers.any(),
                extraClaims = org.mockito.ArgumentMatchers.any(),
            )
        ).thenReturn(
            AuthTokenResp(accessToken = "at", refreshToken = null, tokenType = "Bearer", expiresIn = 3600L)
        )

        val result = controller.switchContext(SwitchContextReq(tenantId = "tu-20", spaceId = "su-40"))

        assertEquals("at", result.accessToken)
        assertNull(result.refreshToken)
        // 同样校验 clientId 为 login-client，避免回退到默认值。
        val clientIdCaptor = ArgumentCaptor.forClass(String::class.java)
        verify(tokenService).generateToken(
            userId = org.mockito.ArgumentMatchers.anyLong(),
            username = org.mockito.ArgumentMatchers.anyString(),
            tenantCode = org.mockito.ArgumentMatchers.any(),
            tenantId = org.mockito.ArgumentMatchers.any(),
            tenantName = org.mockito.ArgumentMatchers.any(),
            clientId = clientIdCaptor.capture(),
            scopes = org.mockito.ArgumentMatchers.any(),
            extraClaims = org.mockito.ArgumentMatchers.any(),
        )
        assertEquals("globex-login-client", clientIdCaptor.value)
    }
}
