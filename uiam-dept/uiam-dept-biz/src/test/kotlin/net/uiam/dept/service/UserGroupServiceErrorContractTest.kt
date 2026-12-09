package net.uiam.dept.service

import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.authz.repository.RoleRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import net.uiam.dept.domain.entity.UserGroupEntity
import net.uiam.dept.domain.req.CreateUserGroupReq
import net.uiam.dept.domain.req.UpdateUserGroupReq
import net.uiam.dept.repository.UserGroupMemberRepository
import net.uiam.dept.repository.UserGroupRepository
import net.uiam.dept.service.impl.UserGroupServiceImpl
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18 第二波：UserGroupServiceImpl 服务层裸异常换接 throwError 的错误契约单测
 * （纯 Mockito，不连库、不起 Spring 上下文）。
 *
 * 钉死三类行为变化：
 * - 按 uuid 查不到（租户）→ tenant_not_found；标识格式非法（用户ID/空间ID）→ invalid_parameter；
 * - 已存在（用户组代码重复）→ resource_already_exists（409）；
 * - 内部 id 防御守卫与本文件既有角色管理通道（assignRole 等已走 RESOURCE_NOT_FOUND）同形。
 */
class UserGroupServiceErrorContractTest {

    private val repository = mock(UserGroupRepository::class.java)
    private val memberRepository = mock(UserGroupMemberRepository::class.java)
    private val subjectRoleRepository = mock(SubjectRoleRepository::class.java)
    private val roleRepository = mock(RoleRepository::class.java)
    private val tenantBaseService = mock(ITenantBaseService::class.java)
    private val spaceService = mock(ISpaceService::class.java)
    private val membershipBaseService = mock(IMembershipBaseService::class.java)

    private val service = UserGroupServiceImpl(
        repository,
        memberRepository,
        subjectRoleRepository,
        roleRepository,
        tenantBaseService,
        spaceService,
        membershipBaseService
    )

    @BeforeEach
    fun setUp() {
        RequestContext.clear()
    }

    @AfterEach
    fun tearDown() {
        RequestContext.clear()
    }

    private fun assertBusinessError(
        errorCode: ErrorCodeEnum,
        expectedDetail: String? = null,
        block: () -> Unit
    ): ProblemException {
        val exception = assertThrows(ProblemException::class.java, block)
        assertEquals(errorCode.problemCode, exception.code)
        if (expectedDetail != null) {
            assertEquals(expectedDetail, exception.detail)
        }
        return exception
    }

    private fun group(
        id: Long?,
        uuid: String = "ug-$id",
        tenantId: Long = 200L,
        code: String = "admins",
        name: String = "管理员组"
    ) = UserGroupEntity(id = id, uuid = uuid, tenantId = tenantId, code = code, name = name)

    // ========== create（POST /v1/user-groups 直通服务层） ==========

    @Test
    fun `create with unknown tenant uuid fails tenant_not_found`() {
        `when`(tenantBaseService.getByUuid("t-unknown")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.TENANT_NOT_FOUND, "无效的租户: t-unknown") {
            service.create(
                CreateUserGroupReq(tenantId = "t-unknown", code = "admins", name = "管理员组")
            )
        }
    }

    @Test
    fun `create with duplicate code fails resource_already_exists`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(TenantResp(id = "t-1", internalId = 200L, code = "acme"))
        `when`(repository.findGroupByCode(200L, "admins")).thenReturn(group(id = 9L))

        assertBusinessError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "用户组代码已存在: admins") {
            service.create(
                CreateUserGroupReq(tenantId = "t-1", code = "admins", name = "管理员组")
            )
        }
    }

    @Test
    fun `create with unknown space uuid fails invalid_parameter`() {
        `when`(tenantBaseService.getByUuid("t-1")).thenReturn(TenantResp(id = "t-1", internalId = 200L, code = "acme"))
        `when`(repository.findGroupByCode(200L, "admins")).thenReturn(null)
        `when`(spaceService.getByUuid("bad-space")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID: bad-space") {
            service.create(
                CreateUserGroupReq(tenantId = "t-1", code = "admins", name = "管理员组", spaceId = "bad-space")
            )
        }
    }

    // ========== updateByUuid（PUT /sysv1/user-groups/{id}） ==========

    @Test
    fun `updateByUuid with duplicate code fails resource_already_exists`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(
            group(id = 5L, uuid = "ug-1", code = "old-code", name = "旧名称")
        )
        `when`(repository.findGroupByCode(200L, "new-code")).thenReturn(group(id = 6L, uuid = "ug-6"))

        assertBusinessError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "用户组代码已存在: new-code") {
            service.updateByUuid("ug-1", UpdateUserGroupReq(code = "new-code"))
        }
    }

    // ========== deleteByUuid（DELETE /sysv1/user-groups/{id}） ==========

    @Test
    fun `deleteByUuid when internal id missing fails resource_not_found`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = null, uuid = "ug-1"))

        assertBusinessError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: ug-1") {
            service.deleteByUuid("ug-1")
        }
    }

    // ========== 成员管理（POST/DELETE /sysv1/user-groups/{id}/users） ==========

    @Test
    fun `addUsers with malformed user id fails invalid_parameter`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = 5L, uuid = "ug-1"))
        `when`(membershipBaseService.getByUuid("bad-user")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID: bad-user") {
            service.addUsers("ug-1", listOf("bad-user"))
        }
    }

    @Test
    fun `addUsers when group internal id missing fails resource_not_found`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = null, uuid = "ug-1"))

        assertBusinessError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: ug-1") {
            service.addUsers("ug-1", listOf("0196f5d6-8d2c-7e4d-88c4-dfe4ee775777"))
        }
    }

    @Test
    fun `removeUsers with malformed user id fails invalid_parameter`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = 5L, uuid = "ug-1"))
        `when`(membershipBaseService.getByUuid("bad-user")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID: bad-user") {
            service.removeUsers("ug-1", listOf("bad-user"))
        }
    }

    @Test
    fun `removeUsers when group internal id missing fails resource_not_found`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = null, uuid = "ug-1"))

        assertBusinessError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: ug-1") {
            service.removeUsers("ug-1", listOf("0196f5d6-8d2c-7e4d-88c4-dfe4ee775777"))
        }
    }

    @Test
    fun `listMembersByUuid when group internal id missing fails resource_not_found`() {
        `when`(repository.findGroupByUuid("ug-1")).thenReturn(group(id = null, uuid = "ug-1"))

        assertBusinessError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "用户组内部ID缺失: ug-1") {
            service.listMembersByUuid("ug-1")
        }
    }

    // ========== 分页查询（GET /v1/user-groups?space_id=…） ==========

    @Test
    fun `listPageByFilter with unknown space id fails invalid_parameter`() {
        `when`(spaceService.getByUuid("bad-space")).thenReturn(null)

        assertBusinessError(ErrorCodeEnum.INVALID_PARAMETER, "无效的空间ID: bad-space") {
            service.listPageByFilter(
                tenantId = 200L,
                spaceId = "bad-space",
                extraCondition = null,
                orderBy = emptyList(),
                pageNum = 1L,
                pageSize = 20L
            )
        }
    }
}
