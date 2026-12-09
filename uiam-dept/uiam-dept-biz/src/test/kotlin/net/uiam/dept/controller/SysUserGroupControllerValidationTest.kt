package net.uiam.dept.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.dept.service.IUserGroupService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18：SysUserGroupController 请求体缺 userIds 时，
 * 从裸 IllegalArgumentException（500）换接为 400 validation_error 的代表站点验证。
 */
class SysUserGroupControllerValidationTest {

    private val controller = SysUserGroupController(mock(IUserGroupService::class.java))

    @Test
    fun `missing userIds reports validation_error on add`() {
        val ex = assertThrows(ProblemException::class.java) {
            controller.addUsersToGroup("group-1", emptyMap())
        }
        assertEquals("validation_error", ex.code)
        assertEquals("userIds 不能为空", ex.detail)
    }

    @Test
    fun `missing userIds reports validation_error on remove`() {
        val ex = assertThrows(ProblemException::class.java) {
            controller.removeUsersFromGroup("group-1", mapOf("other" to "x"))
        }
        assertEquals("validation_error", ex.code)
        assertEquals("userIds 不能为空", ex.detail)
    }
}
