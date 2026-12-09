package net.uiam.core.controller.user

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.UserSpacesResp
import net.uiam.core.exception.throwError
import net.uiam.core.service.user.ISpaceService

/**
 * 空间管理 Controller
 *
 * 提供空间相关的 API：
 * - 查询用户可访问的空间列表
 * - 切换当前空间
 *
 * @author UIAM Team
 * @since 2026-02-26
 */
@Tag(name = "🏢 空间管理", description = "空间查询和切换")
@RestController
@RequestMapping("/v1/user/spaces")
class SpaceController(
    private val spaceService: ISpaceService
) {
    private val logger = org.slf4j.LoggerFactory.getLogger(SpaceController::class.java)


    /**
     * 获取用户可访问的空间列表
     *
     * GET /v1/user/spaces
     *
     * 返回用户可访问的所有空间，按更新时间降序排列
     * 前端可以自动选择第一个作为默认空间
     */
    @GetMapping
    @Operation(summary = "获取用户空间列表", description = "获取当前用户可访问的所有空间")
    fun getUserSpaces(): UserSpacesResp {
        logger.info("=== SpaceController.getUserSpaces() 开始 ===")

        val tenantId = RequestContext.getTenantId()
        val userId = RequestContext.getUserId()

        logger.info("从 RequestContext 获取:")
        logger.info("  tenantId: $tenantId")
        logger.info("  userId: $userId")

        // 验证上下文
        val tenantIdLong = tenantId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID")
        val userIdLong = userId
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的用户ID")

        // 获取用户可访问的空间列表（服务层已按主空间优先排序）
        val spaces = spaceService.getSpacesByUser(tenantIdLong, userIdLong)

        // 选择主空间优先的第一个空间作为当前空间
        val currentSpace = spaces.firstOrNull()

        logger.info("查询结果:")
        logger.info("  空间总数: ${spaces.size}")
        logger.info("  当前空间: ${currentSpace?.name ?: "无"}")

        logger.info("=== SpaceController.getUserSpaces() 完成 ===")

        return UserSpacesResp(
            currentSpace = currentSpace,
            spaces = spaces
        )
    }
}
