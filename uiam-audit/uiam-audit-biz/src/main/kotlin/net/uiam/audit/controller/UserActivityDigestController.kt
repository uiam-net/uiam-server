package net.uiam.audit.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.domain.req.UserActivityDigestReq
import net.uiam.audit.domain.resp.UserActivityDigestResp
import net.uiam.audit.service.impl.UserActivityDigestService
import net.uiam.authz.annotation.RequiresPermission

/**
 * 用户行为基线解读 Controller（activity-digest P14）
 *
 * 管理端对单个成员做"当前窗口 vs 自身历史基线"的行为统计对比（失败率/深夜/
 * 新模块/新 IP 等），LLM 生成中文偏离解读。查询条件只由服务端数据拼装，
 * 零写入；确定性统计与叙述同屏回传。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Tag(name = "📝 审计日志", description = "审计日志查询与智能解读")
@RestController
class UserActivityDigestController(
    private val digestService: UserActivityDigestService
) {

    @Operation(
        summary = "AI 用户行为基线解读",
        description = "对比成员当前窗口（current_days，缺省 7，钳制 1-30）与基线窗口" +
            "（baseline_days，缺省 30，钳制 7-90，即该成员自身历史）的行为统计，" +
            "LLM 生成中文偏离解读；统计数字确定性计算与叙述同屏，可互相校验。基线为空只描述当前。零写入"
    )
    @PostMapping("/admv1/audit-logs/activity-digest")
    @RequiresPermission(value = ["tenant:audit:view"])
    fun digest(@RequestBody req: UserActivityDigestReq): UserActivityDigestResp =
        digestService.digest(req)
}
