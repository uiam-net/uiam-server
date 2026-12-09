package net.uiam.authz.controller

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import net.uiam.authz.service.IPermissionService
import net.uiam.authz.service.impl.PermissionExplanationService
import net.uiam.authz.service.impl.PermissionRecommendationService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * R18：PermissionController 路径参数 userId 无法解析为数字时，
 * 从裸 IllegalArgumentException（500）换接为 400 invalid_parameter 的代表站点验证。
 */
class PermissionControllerInvalidUserIdTest {

    private val controller = PermissionController(
        mock(IPermissionService::class.java),
        mock(PermissionExplanationService::class.java),
        mock(PermissionRecommendationService::class.java)
    )

    @Test
    fun `non numeric userId reports invalid_parameter`() {
        val ex = assertThrows(ProblemException::class.java) {
            controller.getUserEffectiveRoles("not-a-number")
        }
        assertEquals("invalid_parameter", ex.code)
        assertEquals("无效的用户ID", ex.detail)
    }
}
