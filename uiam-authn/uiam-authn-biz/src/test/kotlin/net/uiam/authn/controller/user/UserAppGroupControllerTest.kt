package net.uiam.authn.controller.user

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import net.uiam.authn.repository.AppGroupMemberRepository
import net.uiam.authn.service.AppVisibilityService
import net.uiam.authn.support.CurrentUserHelper
import net.uiam.authn.support.UserCurrentContext
import net.uiam.core.domain.entity.AppGroupEntity
import net.uiam.core.repository.AppGroupRepository

/**
 * [UserAppGroupController] 单元测试。
 *
 * 验证：仅包含可见应用的分组才返回；appCount = 分组应用与可见集合的交集大小；
 * 可见集合为空或租户无分组时返回空列表。
 */
class UserAppGroupControllerTest {

    private val currentUserHelper: CurrentUserHelper = mock(CurrentUserHelper::class.java)
    private val appVisibilityService: AppVisibilityService = mock(AppVisibilityService::class.java)
    private val appGroupMemberRepository: AppGroupMemberRepository = mock(AppGroupMemberRepository::class.java)
    private val appGroupRepository: AppGroupRepository = mock(AppGroupRepository::class.java)

    private val controller = UserAppGroupController(
        currentUserHelper = currentUserHelper,
        appVisibilityService = appVisibilityService,
        appGroupMemberRepository = appGroupMemberRepository,
        appGroupRepository = appGroupRepository,
    )

    private val ctx = UserCurrentContext(
        membershipId = 100L, identityId = 200L, tenantId = 10L, spaceId = 30L
    )

    private fun group(id: Long, name: String, code: String = "g-$id") = AppGroupEntity(
        id = id, uuid = "uuid-$id", tenantId = 10L, name = name, code = code, status = 1
    )

    private fun stubContext() {
        `when`(currentUserHelper.getCurrentUserContext()).thenReturn(ctx)
    }

    @Test
    fun `listGroups returns empty when no visible apps`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(emptySet())

        assertTrue(controller.listGroups().data.isEmpty())
    }

    @Test
    fun `listGroups returns only groups containing visible apps`() {
        stubContext()
        val visible = setOf(1L, 3L) // 可见应用
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(visible)
        `when`(appGroupRepository.listByTenant(10L)).thenReturn(
            listOf(group(7L, "Group A"), group(8L, "Group B"), group(9L, "Group C"))
        )
        // group7: apps {1,2}; group8: apps {3}; group9: apps {2,4} (与可见无交集)
        `when`(appGroupMemberRepository.findAppIdsByGroupIds(10L, listOf(7L, 8L, 9L)))
            .thenReturn(
                mapOf(
                    7L to listOf(1L, 2L),
                    8L to listOf(3L),
                    9L to listOf(2L, 4L),
                )
            )

        val result = controller.listGroups()

        assertEquals(2, result.data.size)
        // group7 交集 {1} → appCount=1；group8 交集 {3} → appCount=1；group9 无交集 → 不出现
        val groupUuids = result.data.map { it.uuid }.toSet()
        assertTrue(groupUuids.contains("uuid-7"))
        assertTrue(groupUuids.contains("uuid-8"))
        assertTrue(!groupUuids.contains("uuid-9"))
        assertEquals(1, result.data.first { it.uuid == "uuid-7" }.appCount)
        assertEquals(1, result.data.first { it.uuid == "uuid-8" }.appCount)
        assertEquals("Group A", result.data.first { it.uuid == "uuid-7" }.name)
    }

    @Test
    fun `listGroups returns empty when tenant has no groups`() {
        stubContext()
        `when`(appVisibilityService.listVisibleAppIds(ctx)).thenReturn(setOf(1L))
        `when`(appGroupRepository.listByTenant(10L)).thenReturn(emptyList())

        assertTrue(controller.listGroups().data.isEmpty())
    }
}
