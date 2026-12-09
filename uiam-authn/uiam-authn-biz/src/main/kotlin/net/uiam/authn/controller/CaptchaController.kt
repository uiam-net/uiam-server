package net.uiam.authn.controller

import net.uiam.authn.domain.query.CaptchaGenerateQuery
import net.uiam.authn.domain.req.RefreshCaptchaReq
import net.uiam.authn.domain.req.VerifyCaptchaReq
import net.uiam.authn.domain.resp.CaptchaResp
import net.uiam.authn.service.ICaptchaService
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.*
import jakarta.validation.Valid
import net.uiam.audit.annotation.AuditIgnore

/**
 * 验证码控制器
 *
 * 提供验证码生成和验证接口
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Tag(name = "🔐 验证码", description = "验证码生成和验证")
@RestController
@RequestMapping("/v1/captcha")
class CaptchaController(
    private val captchaService: ICaptchaService
) {

    /**
     * 生成验证码
     *
     * GET /v1/captcha/generate
     *
     * @param captchaId 验证码 ID（客户端生成的唯一标识）
     * @return 验证码数据
     */
    /**
     * 生成验证码（标准形态：POST /v1/captcha，REST 标准 R3 §1.2 GET 无副作用）
     */
    @Operation(summary = "生成验证码", description = "生成图形验证码")
    @PostMapping
    fun generateCaptcha(
        query: CaptchaGenerateQuery
    ): CaptchaResp {
        return captchaService.generateCaptcha(query.captchaId)
    }

    /**
     * 旧形态（弃用窗口）：GET /v1/captcha/generate 将在一个发布周期后移除
     */
    @Deprecated("改用 POST /v1/captcha，本路径将在一个发布周期后移除")
    @Operation(summary = "生成验证码（旧路径，已弃用）")
    @GetMapping("/generate")
    fun generateCaptchaLegacy(
        query: CaptchaGenerateQuery
    ): CaptchaResp {
        return generateCaptcha(query)
    }

    /**
     * 刷新验证码
     *
     * POST /v1/captcha/refresh
     *
     * @param request 刷新请求
     * @return 新的验证码数据
     */
    @Operation(summary = "刷新验证码", description = "刷新指定 ID 的验证码")
    @PostMapping("/refresh")
    @AuditIgnore
    fun refreshCaptcha(@Valid @RequestBody request: RefreshCaptchaReq): CaptchaResp {
        return captchaService.refreshCaptcha(request.captchaId)
    }

    /**
     * 验证验证码
     *
     * POST /v1/captcha/verify
     *
     * @param request 验证请求
     * @return 验证结果
     */
    @Operation(summary = "验证验证码", description = "验证用户输入的验证码是否正确")
    @PostMapping("/verify")
    @AuditIgnore
    fun verifyCaptcha(@Valid @RequestBody request: VerifyCaptchaReq) {
        captchaService.verifyCaptcha(request.captchaId, request.code)
    }
}
