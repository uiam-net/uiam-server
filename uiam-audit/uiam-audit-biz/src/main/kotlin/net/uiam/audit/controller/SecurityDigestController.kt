package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.req.SecurityDigestReq
import net.uiam.audit.domain.resp.SecurityDigestResp
import net.uiam.audit.service.impl.SecurityDigestService
import net.uiam.authz.annotation.RequiresPermission

/**
 * 安全摘要 Controller（security-digest P5）
 *
 * 管理端按时间窗生成租户安全摘要（告警 + 失败登录聚合 → LLM 叙述 + 关注项）。
 * On-demand 生成，零写入；确定性计数与叙述同屏回传。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Tag(name = "🚨 安全告警", description = "安全事件告警与处置")
@RestController
class SecurityDigestController(
    private val digestService: SecurityDigestService
) {

    @Operation(
        summary = "AI 安全摘要",
        description = "按时间窗（days，缺省 7，钳制 1-90）聚合告警与失败登录统计，" +
            "LLM 生成叙事摘要与关注项；metrics 确定性计数与叙述同屏，可互相校验。零写入"
    )
    @PostMapping("/admv1/security-digest")
    @RequiresPermission(value = ["tenant:audit:view"])
    fun generate(@RequestBody(required = false) req: SecurityDigestReq?): SecurityDigestResp =
        digestService.generate(req?.days)
}
