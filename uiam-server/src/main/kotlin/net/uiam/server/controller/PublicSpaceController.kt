package net.uiam.server.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.user.ISpaceService

/**
 * 公开空间信息 Controller
 *
 * 提供不需要认证的空间信息查询接口，供用户门户登录页使用。
 */
@Tag(name = "🌐 公开接口", description = "不需要认证的公开接口")
@RestController
@RequestMapping("/v1/public/spaces")
class PublicSpaceController(
    private val spaceService: ISpaceService
) {

    /**
     * 通过空间 ID 获取空间公开信息
     *
     * GET /v1/public/spaces/{id}
     */
    @GetMapping("/{id}")
    @Operation(summary = "获取空间公开信息", description = "通过空间ID获取空间的公开基本信息，用于登录页展示")
    fun getSpaceById(@PathVariable id: String): Map<String, Any?> {
        val space = spaceService.getByUuid(id)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在")

        return mapOf(
            "id" to space.id,
            "code" to space.code,
            "name" to space.name,
            "description" to space.description,
            "mode" to space.mode,
            "status" to space.status,
        )
    }
}
