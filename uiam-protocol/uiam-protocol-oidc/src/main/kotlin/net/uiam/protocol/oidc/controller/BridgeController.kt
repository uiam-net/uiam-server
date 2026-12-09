package net.uiam.protocol.oidc.controller

import com.fasterxml.jackson.annotation.JsonProperty
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RestController
import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.service.IBridgeTicketService
import net.uiam.authn.service.blocksLegacyLoginToken
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * Bridge 一次性票据消费端点（task-6，spec §3.1；无状态 SPA 适配）
 *
 * 整页跳转型社交登录的最后一环：connector REDIRECT 回调端点完成登录后把 JWT 换成
 * 60s 一次性 bridgeToken 并 302 到 `${uiam.portal.base-url}/login?bridge={bridgeToken}`；
 * Portal SPA 登录页据此调用本端点换回 [AuthTokenResp]（携带可选的 `flow` continuation，
 * 当仍需 MFA 补验或触发 DENIED 时凭证字段置空）。
 *
 * 安全边界：
 * - 票据一次性（服务层读取即删）：二次消费得到 401 业务异常，无重放窗口；
 * - JWT 只在 Redis，不落 URL / 访问日志 / Referer；
 * - 无效/过期/已消费统一 ONE_TIME_TOKEN_INVALID（401），不区分原因、不泄露细节；
 * - permitAll 由 SecurityConfig 方法级精确路径 `POST /v1/authn/bridge/consume` 显式声明。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@Tag(name = "Bridge", description = "Portal 登录一次性票据（整页跳转型社交登录回跳）")
@RestController
@RequestMapping("/v1/authn/bridge")
class BridgeController(
    private val bridgeTicketService: IBridgeTicketService,
) {

    @Operation(summary = "消费 bridge 一次性票据", description = "60s 一次性：读取即删；无效/过期/已消费返回 401")
    @PostMapping("/consume")
    fun consume(@RequestBody req: BridgeConsumeReq): AuthTokenResp {
        val content = bridgeTicketService.consumeWithFlow(req.bridgeToken)
            ?: throwError(ErrorCodeEnum.ONE_TIME_TOKEN_INVALID, "bridge 票据无效或已过期")

        // task-14（spec §6.3）：票据携带 REDIRECT 回调端点回填的 continuation 时挂到响应
        // flow 字段（PENDING 补 MFA / COMPLETED / DENIED）。
        // 终审 C2：置空判定改按**票据内容**——continuation 处于"登录未完成"状态
        // （PENDING 补 MFA / DENIED 策略拒绝）即置空凭证材料（服务端硬强制），与客户端
        // 是否回传 flow_token 无关（旧判定 `req.flowToken.isBlank()` 可被任何读到 302 URL
        // 的人在 60s 窗口内不带 flow_token 直接 consume 绕过 MFA 补验）。置空契约：
        // accessToken=""（非空 String 保型置空，SDK 镜像类型不变）+ refreshToken=null
        // （防 refresh 换新 access_token 绕过 MFA）；tokenType/expiresIn 为结构元数据保留，
        // idToken/scope 社交通道本就为 null 不动。
        // flow=null 的旧形状票据（task-14 之前签发/不带 flow 的 issue）走原路径原样返回
        // （向后兼容）；COMPLETED continuation（登录已完成）凭证材料保留。
        val flow = content.flow
        return when {
            flow?.blocksLegacyLoginToken() == true ->
                content.token.copy(flow = flow, accessToken = "", refreshToken = null)
            flow != null -> content.token.copy(flow = flow)
            else -> content.token
        }
    }

    /**
     * bridgeToken 为不透明随机串（SecureRandom 64 位 hex），不含任何 Long id——
     * 符合 uuid-only 外部契约（不透明串即凭证）。
     *
     * wire format 锁定（终审 F-1）：全局 SNAKE_CASE 策略下线上键本就是 bridge_token，
     * 显式注解锁死现状（Portal SPA 按 snake 键发送），不改变任何线上键名。
     * flow_token 为 task-14 可选回传字段。
     */
    data class BridgeConsumeReq(
        @field:JsonProperty("bridge_token")
        val bridgeToken: String = "",

        @field:JsonProperty("flow_token")
        val flowToken: String = "",
    )
}
