package net.uiam.authn.service

import net.uiam.authn.domain.resp.AuthTokenResp
import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * Bridge 一次性票据服务接口（task-6，spec §3.1；task-14 增 flow continuation 携带）
 *
 * 整页跳转型社交登录：provider 回调托管侧回调端点完成登录后，签发的 JWT 不直接落
 * 回跳 URL（防进入访问日志/Referer/浏览器历史），而是换取一个 60s 一次性、读取即删的
 * 不透明 bridgeToken，302 到 `/login?bridge={token}`，由托管页调用
 * `POST /v1/authn/bridge/consume` 换回 [AuthTokenResp]。
 *
 * 接口置于 authn-api：protocol-oidc（托管页消费方）与 connector-core（REDIRECT 回调
 * 签发方）只依赖 authn-api；实现 [BridgeTicketService] 在 authn-biz，与 ITokenService
 * 的跨模块装配约定一致（uiam-authn-biz 仅整机装配时在场）。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
interface IBridgeTicketService {

    /**
     * 签发 bridge 票据：生成不透明随机 bridgeToken（SecureRandom ≥32 字节 hex），
     * 以 `authn:bridge:{bridgeToken}` → [token] 序列化 JSON 写入 Redis，TTL 60s。
     *
     * @param token 登录成功后签发的完整 token 响应（含 JWT access_token）
     * @return 不透明一次性 bridgeToken
     */
    fun issue(token: AuthTokenResp): String

    /**
     * task-14：带 flow continuation 的签发变体。
     *
     * REDIRECT 回调端点在 provider 验证成功、membership 内部 id 在手处完成主因子
     * 回填后，把推进后的 [FlowInstanceResp]（result 已剥离）随票据一并暂存；托管页
     * consume 时凭回传的 flow_token 领取（见 [consumeWithFlow]）。
     *
     * @param flow 回填 continuation（PENDING / COMPLETED / DENIED；result 已剥离）
     */
    fun issueWithFlow(token: AuthTokenResp, flow: FlowInstanceResp): String

    /**
     * 一次性消费 bridge 票据：原子 delete 占位，删除成功者才有消费权（并发下输家即"已消费"）。
     *
     * @return 签发时的 [AuthTokenResp]；票据无效/过期/已消费（含并发输家）/数据损坏时返回 null
     */
    fun consume(bridgeToken: String): AuthTokenResp?

    /**
     * task-14：消费 bridge 票据并取回暂存的 flow continuation（如有）。
     * 占位/一次性语义与 [consume] 完全一致。
     */
    fun consumeWithFlow(bridgeToken: String): BridgeTicketContent?

    /**
     * 票据消费结果：token + 可选的社交回调回填 flow continuation。
     * 旧形状票据（仅 token）flow 恒为 null。
     */
    data class BridgeTicketContent(
        val token: AuthTokenResp,
        val flow: FlowInstanceResp? = null,
    )
}
