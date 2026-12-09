package net.uiam.authn.controller.user

import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry
import net.uiam.core.domain.enums.ErrorCodeEnum
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertSame
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anySet
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.authn.domain.UserLaunchContext
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.domain.query.UserApplicationQuery
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.repository.AppGroupMemberRepository
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.service.IApplicationLaunchService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

/**
 * [UserApplicationController] 单元测试。
 *
 * 风格参照 [net.uiam.authn.controller.DevicePolicyControllerUuidContractTest]：
 * 直接构造控制器、mock 协作对象、直接调用方法。控制器是薄层，重点验证可见性算法的接线
 * （不再泄漏租户全量应用）与 launch 链路到 [IApplicationLaunchService] 的委托。
 * 使用原生 Mockito（无 mockito-kotlin，见 Task 1 结论）。
 */
class UserApplicationControllerTest {

    // R6：problem 码表注册（模块单测无 Spring 装配，幂等注册保证 statusForCode 可用）
    companion object {
        init {
            UiamProblemCodes.registerAll()
        }
    }

    private val currentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val appVisibilityService: AppVisibilityService = mock(AppVisibilityService::class.java)
    private val applicationRepository: ApplicationRepository = mock(ApplicationRepository::class.java)
    private val appGroupMemberRepository: AppGroupMemberRepository = mock(AppGroupMemberRepository::class.java)
    private val appGroupRepository: net.uiam.core.repository.AppGroupRepository =
        mock(net.uiam.core.repository.AppGroupRepository::class.java)
    private val membershipRepository: MembershipRepository = mock(MembershipRepository::class.java)
    private val applicationLaunchService: IApplicationLaunchService = mock(IApplicationLaunchService::class.java)

    private val controller = UserApplicationController(
        currentUserHelper = currentUserHelper,
        appVisibilityService = appVisibilityService,
        applicationRepository = applicationRepository,
        appGroupMemberRepository = appGroupMemberRepository,
        appGroupRepository = appGroupRepository,
        membershipRepository = membershipRepository,
        applicationLaunchService = applicationLaunchService,
    )

    private val ctx = UserCurrentContext(
        membershipId = 100L,
        identityId = 200L,
        tenantId = 10L,
        spaceId = 30L,
    )

    private fun app(
        id: Long,
        name: String,
        type: String = "SPA",
        clientId: String = "client-$id",
        allowedGrantTypes: String? = null,
    ): ApplicationEntity {
        return ApplicationEntity(
            id = id,
            uuid = "uuid-$id",
            tenantId = 10L,
            clientId = clientId,
            name = name,
            type = type,
            status = 1,
            createdAt = OffsetDateTime.now(),
            allowedGrantTypes = allowedGrantTypes,
        )
    }

    private fun stubContext() {
        `when`(currentUserHelper.getCurrentUserContext()).thenReturn(ctx)
    }

    // ================================ list ================================

    @Test
    fun `listApplications returns empty page when no visible apps`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(emptySet())

        val result = controller.listApplications(UserApplicationQuery())

        assertTrue(result.data.isEmpty())
        assertEquals(0L, result.pagination.total)
        // 仓库不应被调用（短路优化）
        verify(applicationRepository, never()).findAppsByIds(anyLong(), anySet())
    }

    @Test
    fun `listApplications returns only visible apps`() {
        stubContext()
        val visible = setOf(1L, 2L)
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(visible)
        `when`(applicationRepository.findAppsByIds(10L, visible)).thenReturn(
            listOf(app(1L, "App One"), app(2L, "App Two"))
        )

        val result = controller.listApplications(UserApplicationQuery(pageNum = 1, pageSize = 20))

        assertEquals(2, result.data.size)
        assertEquals(2L, result.pagination.total)
        val ids = result.data.map { it.id }
        assertTrue(ids.contains("1"))
        assertTrue(ids.contains("2"))
    }

    @Test
    fun `listApplications limit returns top N without paging`() {
        stubContext()
        val visible = setOf(1L, 2L, 3L)
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(visible)
        `when`(applicationRepository.findAppsByIds(10L, visible)).thenReturn(
            listOf(app(1L, "App One"), app(2L, "App Two"), app(3L, "App Three"))
        )

        val result = controller.listApplications(UserApplicationQuery(limit = 2))

        assertEquals(2, result.data.size)
        assertEquals(2L, result.pagination.total)
    }

    @Test
    fun `listApplications groupId filter intersects with visible set`() {
        stubContext()
        val visible = setOf(1L, 2L)
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(visible)
        // group 7 has apps 2 and 99; only 2 intersects visible（groupId 为分组 uuid）
        `when`(appGroupRepository.findByUuid("gu-7"))
            .thenReturn(net.uiam.core.domain.entity.AppGroupEntity(id = 7L, uuid = "gu-7", tenantId = 10L, name = "G", code = "g7", status = 1))
        `when`(appGroupMemberRepository.findAppIdsByGroupIds(10L, listOf(7L)))
            .thenReturn(mapOf(7L to listOf(2L, 99L)))
        `when`(applicationRepository.findAppsByIds(10L, setOf(2L))).thenReturn(listOf(app(2L, "App Two")))

        val result = controller.listApplications(UserApplicationQuery(groupId = "gu-7"))

        assertEquals(1, result.data.size)
        assertEquals("2", result.data[0].id)
        assertEquals(1L, result.pagination.total)
    }

    @Test
    fun `listApplications does not leak tenant-wide apps (visibility is the gate)`() {
        stubContext()
        // 可见集合只有 1，仓库入参也只应是可见集合，而非全租户
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppsByIds(10L, setOf(1L))).thenReturn(listOf(app(1L, "App One")))

        val result = controller.listApplications(UserApplicationQuery())

        assertEquals(1, result.data.size)
        verify(applicationRepository).findAppsByIds(10L, setOf(1L))
    }

    // ================================ getApplication ================================

    @Test
    fun `getApplication throws 403 when app not visible`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))

        val ex = assertThrows<ProblemException> { controller.getApplication("2") }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)       // ACCESS_DENIED
        assertEquals(403, ProblemRegistry.statusForCode(ex.code))
        verify(applicationRepository, never()).findAppById(anyLong())
    }

    @Test
    fun `getApplication throws 400 for non-numeric id`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))

        val ex = assertThrows<ProblemException> { controller.getApplication("abc") }

        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)       // INVALID_PARAMETER
        assertEquals(400, ProblemRegistry.statusForCode(ex.code))
    }

    @Test
    fun `getApplication throws 404 when visible but not found`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.getApplication("1") }

        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)       // RESOURCE_NOT_FOUND
        assertEquals(404, ProblemRegistry.statusForCode(ex.code))
    }

    @Test
    fun `getApplication returns app when visible`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            // Task 6 Addendum 1：launchable 追加 grant 判定——交互型应用须注册 authorization_code
            app(1L, "App One", type = "Traditional", allowedGrantTypes = "[\"authorization_code\", \"refresh_token\"]")
        )

        val resp = controller.getApplication("1")

        assertEquals("1", resp.id)
        assertEquals("App One", resp.name)
        // 028 词表统一：Resp 对外暴露 WEB/SPA/NATIVE/SERVICE，不再回显内部枚举串
        assertEquals("WEB", resp.type)
        assertEquals("POLICY", resp.visibility.source)
        assertTrue(resp.sso.launchable)
    }

    // ================================ launch ================================

    @Test
    fun `launch throws 403 when app not visible`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))

        val ex = assertThrows<ProblemException> { controller.launch("2") }

        assertEquals(ErrorCodeEnum.ACCESS_DENIED.problemCode, ex.code)       // ACCESS_DENIED / 403
        verify(applicationLaunchService, never())
            .launch(anyStringCaptorSafe(), anyAppCaptorSafe(), anyUserCaptorSafe())
    }

    @Test
    fun `launch throws 400 for non-numeric id`() {
        val ex = assertThrows<ProblemException> { controller.launch("abc") }

        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)       // INVALID_PARAMETER
    }

    @Test
    fun `launch throws 404 when visible but not found`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.launch("1") }

        assertEquals(ErrorCodeEnum.RESOURCE_NOT_FOUND.problemCode, ex.code)       // RESOURCE_NOT_FOUND
    }

    @Test
    fun `launch delegates to launch service with current user context and returns resp`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            app(1L, "App One", type = "SPA", clientId = "spa-client")
        )
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(
            MembershipEntity(id = 100L, username = "alice", email = "alice@example.com")
        )
        val serviceResp = ApplicationLaunchResp.redirect("/oauth2/authorize?client_id=spa-client&response_type=code")
        `when`(
            applicationLaunchService.launch(
                eqTen("10"),
                eqApp(1L),
                eqUser(UserLaunchContext(userId = "100", username = "alice", email = "alice@example.com"))
            )
        ).thenReturn(serviceResp)

        val result = controller.launch("1")

        assertSame(serviceResp, result, "控制器只做可见性 + 上下文组装，启动产物透传自 service")
    }

    @Test
    fun `launch keeps working when membership profile lookup misses`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(app(1L, "App One"))
        `when`(membershipRepository.findMembershipById(100L)).thenReturn(null)
        `when`(
            applicationLaunchService.launch(
                eqTen("10"),
                eqApp(1L),
                eqUser(UserLaunchContext(userId = "100", username = "", email = null))
            )
        ).thenReturn(ApplicationLaunchResp.redirect("https://go.example.com"))

        val result = controller.launch("1")

        assertNotNull(result.launchUrl)
    }

    // ================================ sso.launchable（协议推导） ================================

    @Test
    fun `getApplication derives sso launchable from protocol not app type`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            app(1L, "Saml App", type = "SPA", clientId = "saml-client").also { it.protocol = "SAML" }
        )

        val resp = controller.getApplication("1")

        // 交互型 type 不再决定可启动性：SAML 协议未支持 → 按钮置灰
        assertFalse(resp.sso.launchable)
    }

    @Test
    fun `getApplication exposes entity protocol on resp (U1 contract)`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            app(1L, "Link App", type = "SPA").also { it.protocol = "LINK" }
        )

        val resp = controller.getApplication("1")

        assertEquals("LINK", resp.protocol, "用户端应用面板须回显应用协议（U1 user-app completion Task 1）")
    }

    // Task 6 Addendum 1：OIDC 应用还须注册 authorization_code 才可启动
    // （仅 client_credentials 的存量 M2M 应用回到按钮置灰）。

    @Test
    fun `getApplication grays out oidc app whose allowed grant types lack authorization code`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L, 2L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            app(1L, "M2M App", type = "SERVICE", allowedGrantTypes = "[\"client_credentials\", \"refresh_token\"]")
        )
        `when`(applicationRepository.findAppById(2L)).thenReturn(
            app(2L, "Legacy App", type = "SPA", allowedGrantTypes = null)
        )

        val m2m = controller.getApplication("1")
        assertFalse(m2m.sso.launchable, "仅 client_credentials 的 M2M 应用不可 SSO 启动")

        val legacy = controller.getApplication("2")
        assertFalse(legacy.sso.launchable, "未注册授权类型（无法确认 authorization_code）按 fail-closed 置灰")
    }

    @Test
    fun `getApplication keeps link app launchable without oauth grant types`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(applicationRepository.findAppById(1L)).thenReturn(
            app(1L, "Link App", type = "SPA").also {
                it.protocol = "LINK"
                it.allowedGrantTypes = null
            }
        )

        val resp = controller.getApplication("1")

        // LINK/HEADER 启动不走 OAuth 授权端点，grant_types 与 launchable 无关
        assertTrue(resp.sso.launchable)
    }

    /** Mockito 匹配器对 Kotlin 非空参数返回 null，须用 `?:` 兜底（同 AppTemplateServiceTest 惯例） */
    private fun anyStringCaptorSafe(): String = org.mockito.ArgumentMatchers.anyString() ?: ""

    private fun anyAppCaptorSafe(): ApplicationEntity =
        org.mockito.ArgumentMatchers.any(ApplicationEntity::class.java) ?: ApplicationEntity()

    private fun anyUserCaptorSafe(): UserLaunchContext =
        org.mockito.ArgumentMatchers.any(UserLaunchContext::class.java)
            ?: UserLaunchContext(userId = "", username = "")

    private fun eqTen(value: String): String = org.mockito.ArgumentMatchers.eq(value) ?: value

    private fun eqApp(appId: Long): ApplicationEntity =
        org.mockito.ArgumentMatchers.argThat { arg: ApplicationEntity -> arg.id == appId } ?: ApplicationEntity()

    private fun eqUser(expected: UserLaunchContext): UserLaunchContext =
        org.mockito.ArgumentMatchers.argThat { arg: UserLaunchContext ->
            arg.userId == expected.userId && arg.username == expected.username && arg.email == expected.email
        } ?: expected
}
