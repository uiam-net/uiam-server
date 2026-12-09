package net.uiam.connector.core.controller

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import org.mockito.Mockito.verifyNoInteractions
import org.springframework.test.util.ReflectionTestUtils
import net.uiam.connector.core.domain.req.ConnectorLoginReq
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.connector.core.service.SocialBindingAdminService
import net.uiam.connector.core.service.SocialIdentityService
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * [ConnectorController] / [ConnectorAdminController] 业务失败出口契约（R18）。
 *
 * 控制器裸 `IllegalArgumentException` 一律 500 `internal`，用户可触发的失败被报成服务器
 * 错误；本组用例钉死换接 `throwError` 后的 problem 业务码：
 * - 空间/租户按调用方 uuid/code 查不到 → 专用 404 码（`space_not_found` / `tenant_not_found`）；
 * - space_id 缺失（参数与登录上下文都没有）与无效标识 → `invalid_parameter`（400）；
 * - 请求字段语义校验（不支持的 connector 类型 / 目标参数至少提供一个）→ `validation_error`（400）；
 * - 租户上下文缺失 → `tenant_context_required`（401）。
 */
class ConnectorControllerErrorContractTest {

    private val loginService = mock(SocialLoginService::class.java)
    private val identityService = mock(SocialIdentityService::class.java)
    private val configService = mock(ConnectorConfigService::class.java)
    private val spaceRepository = mock(SpaceRepository::class.java)
    private val identityRepository = mock(IdentityRepository::class.java)
    private val tenantRepository = mock(TenantRepository::class.java)
    private val adminSpaceService = mock(ISpaceService::class.java)
    private val adminTenantService = mock(ITenantBaseService::class.java)
    private val socialBindingAdminService = mock(SocialBindingAdminService::class.java)

    private val controller = ConnectorController().also {
        ReflectionTestUtils.setField(it, "loginService", loginService)
        ReflectionTestUtils.setField(it, "identityService", identityService)
        ReflectionTestUtils.setField(it, "configService", configService)
        ReflectionTestUtils.setField(it, "spaceRepository", spaceRepository)
        ReflectionTestUtils.setField(it, "identityRepository", identityRepository)
        ReflectionTestUtils.setField(it, "tenantRepository", tenantRepository)
    }

    private val adminController = ConnectorAdminController().also {
        ReflectionTestUtils.setField(it, "configService", configService)
        ReflectionTestUtils.setField(it, "tenantService", adminTenantService)
        ReflectionTestUtils.setField(it, "spaceService", adminSpaceService)
        ReflectionTestUtils.setField(it, "socialBindingAdminService", socialBindingAdminService)
    }

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
    }

    @AfterEach
    fun cleanup() {
        RequestContext.clear()
    }

    // ================================ ConnectorController ================================

    @Test
    fun `listConnectors with unknown space uuid - space_not_found instead of 500`() {
        `when`(spaceRepository.findSpaceByUuid("ghost-space")).thenReturn(null)

        val ex = assertThrows<ProblemException> { controller.listConnectors(spaceId = "ghost-space", type = null) }

        assertEquals("space_not_found", ex.code)
        verifyNoInteractions(configService)
    }

    @Test
    fun `listConnectors without space param or login context - invalid_parameter`() {
        val ex = assertThrows<ProblemException> { controller.listConnectors(spaceId = null, type = null) }

        assertEquals("invalid_parameter", ex.code)
        verifyNoInteractions(configService)
    }

    @Test
    fun `listConnectors with unsupported type - validation_error`() {
        `when`(spaceRepository.findSpaceByUuid("space-uuid")).thenReturn(SpaceEntity(id = 7L))

        val ex = assertThrows<ProblemException> { controller.listConnectors(spaceId = "space-uuid", type = "nosuch") }

        assertEquals("validation_error", ex.code)
        verifyNoInteractions(configService)
    }

    @Test
    fun `codeLogin without spaceId tenantCode scene - validation_error`() {
        val ex = assertThrows<ProblemException> {
            controller.codeLogin("weapp", ConnectorLoginReq(jsCode = "js-code"))
        }

        assertEquals("validation_error", ex.code)
        verifyNoInteractions(loginService)
    }

    @Test
    fun `codeLogin with unknown tenantCode - tenant_not_found`() {
        `when`(tenantRepository.findTenantByCode("ghost-tenant")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            controller.codeLogin("weapp", ConnectorLoginReq(jsCode = "js-code", tenantCode = "ghost-tenant"))
        }

        assertEquals("tenant_not_found", ex.code)
        verifyNoInteractions(loginService)
    }

    @Test
    fun `codeLogin with tenant missing default space - space_not_found`() {
        `when`(tenantRepository.findTenantByCode("crm-1001")).thenReturn(TenantEntity(id = 42L))
        `when`(spaceRepository.findSpaceByCode(42L, "default")).thenReturn(null)

        val ex = assertThrows<ProblemException> {
            controller.codeLogin("weapp", ConnectorLoginReq(jsCode = "js-code", tenantCode = "crm-1001"))
        }

        assertEquals("space_not_found", ex.code)
        verifyNoInteractions(loginService)
    }

    // ================================ ConnectorAdminController ================================

    @Test
    fun `batchBind without tenant context - tenant_context_required`() {
        val ex = assertThrows<ProblemException> {
            adminController.batchBind("github", ConnectorAdminController.BatchBindReq(items = emptyList()))
        }

        assertEquals("tenant_context_required", ex.code)
        verifyNoInteractions(socialBindingAdminService)
    }

    @Test
    fun `deleteConfig with unknown space uuid - space_not_found`() {
        // 与用户侧 ConnectorController.requireSpaceInternalId 同码；雪花 id 不再作为空间标识的后备写法
        `when`(adminSpaceService.getByUuid("no-such-space")).thenReturn(null)

        val ex = assertThrows<ProblemException> { adminController.deleteConfig("no-such-space", "github") }

        assertEquals("space_not_found", ex.code)
        assertEquals("空间不存在", ex.detail)
        verifyNoInteractions(configService)
    }

    @Test
    fun `deleteConfig with numeric space id is not resolved as a legacy snowflake id`() {
        // UUID-only 外部契约：数字串只当 uuid 查，查不到即 404，不再回退成内部雪花 id
        `when`(adminSpaceService.getByUuid("123456789")).thenReturn(null)

        val ex = assertThrows<ProblemException> { adminController.deleteConfig("123456789", "github") }

        assertEquals("space_not_found", ex.code)
        verifyNoInteractions(configService)
    }

    @Test
    fun `saveConfig with non-numeric userId - invalid_parameter`() {
        `when`(adminSpaceService.getByUuid("space-uuid")).thenReturn(
            SpaceResp(
                id = "space-uuid", internalId = 7L, code = "s7", name = "空间七",
                tenantId = null, description = null, status = 1, createdAt = "", updatedAt = ""
            )
        )

        val ex = assertThrows<ProblemException> {
            adminController.saveConfig("space-uuid", "github", mapOf("userId" to "abc"))
        }

        assertEquals("invalid_parameter", ex.code)
        verifyNoInteractions(configService)
    }
}
