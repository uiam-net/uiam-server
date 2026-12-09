package net.uiam.authn.controller

import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authn.domain.req.OneTimePasswordChangeReq
import net.uiam.authn.domain.req.PasswordResetConfirmReq
import net.uiam.authn.domain.req.PasswordResetReq
import net.uiam.authn.domain.resp.PasswordResetResp
import net.uiam.authn.service.IOneTimePasswordService
import net.uiam.authn.service.IPasswordResetService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import jakarta.validation.Valid

/**
 * 密码重置控制器
 *
 * 提供密码重置接口与一次性密码改密接口（D6）
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
@Tag(name = "🔑 密码重置", description = "密码重置接口")
@RestController
@RequestMapping("/v1/user/password")
class PasswordResetController(
    private val passwordResetService: IPasswordResetService,
    private val oneTimePasswordService: IOneTimePasswordService,
) {

    /**
     * 请求密码重置
     *
     * POST /v1/password/reset/request
     *
     * 用户通过邮箱或手机号请求重置密码。
     * 系统会生成一个验证码并发送到用户的邮箱或手机。
     *
     * @param request 密码重置请求
     * @return 密码重置响应
     */
    @Operation(
        summary = "请求密码重置",
        description = "通过邮箱或手机号请求重置密码，系统会发送验证码"
    )
    @PostMapping("/reset/request")
    fun requestReset(
        @Valid @RequestBody request: PasswordResetReq
    ): PasswordResetResp {
        return passwordResetService.requestReset(request)
    }

    /**
     * 确认密码重置
     *
     * POST /v1/password/reset/confirm
     *
     * 使用收到的验证码和新密码完成密码重置。
     *
     * @param request 密码重置确认请求
     * @return 密码重置响应
     */
    @Operation(
        summary = "确认密码重置",
        description = "使用验证码和新密码完成密码重置"
    )
    @PostMapping("/reset/confirm")
    fun confirmReset(
        @Valid @RequestBody request: PasswordResetConfirmReq
    ): PasswordResetResp {
        return passwordResetService.confirmReset(request)
    }

    /**
     * 一次性密码改密（D6）
     *
     * POST /v1/user/password/one-time/change（未登录可调用，照 reset 系列端点的放行方式）
     *
     * 持 HR 签发一次性密码的员工用 identifier + one_time_password + new_password
     * 设置正式密码；tenant_code 可选（缺省按 identifier 跨租户解析：恰一个候选继续、
     * 多候选 400 validation_error 要求补 tenant_code、无候选 invalid_credentials）。
     * 成功 204，标记清除后即刻可用新密码登录。
     * 无标记 / 已过期 / 口令不匹配一律 invalid_credentials 并计入登录失败锁定。
     */
    @Operation(
        summary = "一次性密码改密",
        description = "持 HR 签发的一次性密码设置正式密码（未登录可调用，tenant_code 可选），成功后即可用新密码登录"
    )
    @PostMapping("/one-time/change")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.PASSWORD_CHANGE,
        module = "密码重置",
        description = "一次性密码改密（HR 签发流）",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["one_time_password", "new_password"],
    )
    fun changeWithOneTimePassword(@Valid @RequestBody req: OneTimePasswordChangeReq) {
        oneTimePasswordService.changePasswordWithOneTimePassword(
            tenantCode = req.tenantCode,
            identifier = req.identifier,
            oneTimePassword = req.oneTimePassword,
            newPassword = req.newPassword,
        )
    }
}
