package net.uiam.authn.controller

import net.uiam.authn.domain.req.InvitationRegisterRequest
import net.uiam.authn.domain.req.UserRegisterReq
import net.uiam.authn.domain.resp.RegisterResp
import net.uiam.authn.service.IRegisterService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid

/**
 * 注册控制器
 *
 * 提供用户注册接口，包括自注册和邀请码注册
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
@Tag(name = "📝 注册", description = "用户注册接口")
@RestController
@RequestMapping("/v1")
class RegisterController(
    private val registerService: IRegisterService
) {

    /**
     * 用户注册
     *
     * POST /v1/register
     *
     * @param request 注册请求
     * @return 注册响应
     */
    @Operation(
        summary = "用户注册",
        description = "用户自助注册账号"
    )
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/register")
    fun register(@Valid @RequestBody request: UserRegisterReq): RegisterResp {
        return registerService.register(request)
    }

    /**
     * 通过邀请码注册
     *
     * POST /v1/invite/{code}
     *
     * @param code 邀请码
     * @param request 注册请求
     * @return 注册响应
     */
    @ResponseStatus(HttpStatus.CREATED)
    @PostMapping("/invite/{code}")
    @Operation(summary = "通过邀请码注册", description = "使用空间邀请码注册账号并自动加入对应空间")
    fun registerWithInvitation(
        @PathVariable code: String,
        @Valid @RequestBody request: InvitationRegisterRequest
    ): RegisterResp {
        return registerService.registerWithInvitation(code, request)
    }
}
