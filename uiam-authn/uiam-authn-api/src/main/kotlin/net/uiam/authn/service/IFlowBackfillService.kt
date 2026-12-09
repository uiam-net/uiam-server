package net.uiam.authn.service

import net.uiam.authn.flow.domain.resp.FlowInstanceResp

/**
 * 替代认证方式主因子证据回填服务接口（task-14，spec §6.3）
 *
 * 社交（EMBEDDED callback / REDIRECT bridge-consume）、QR 扫码、Passkey assertion
 * 在各自外部端点完成主因子验证后，由接线层凭前端持有的 flow_token 把
 * PRIMARY_FACTOR 证据回填进既有 flow 会话（策略补 MFA 的落点）。
 *
 * 接口置于 authn-api：connector-core（社交两端点）只依赖 authn-api，实现
 * [net.uiam.authn.service.FlowBackfillService] 在 authn-biz 委托
 * FlowEngine——与 IBridgeTicketService 的跨模块装配约定一致
 * （uiam-authn-biz 仅整机装配时在场，接线方一律 optional 装配）。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
interface IFlowBackfillService {

    /**
     * 回填主因子证据并推进 flow（task-14 宽松口径）。
     *
     * 委托 [FlowEngine.recordPrimaryFactor]（会话推进含 REQUIRE 重评），异常口径：
     * - FLOW_SESSION_EXPIRED → warn + 返回 null（"无 flow 继续"：flow 会话过期
     *   不该炸掉已成功的社交/QR/Passkey 主认证，页面可重开 flow）；
     * - FLOW_STAGE_INVALID / FLOW_RETRY_LIMIT 等其它业务异常 → 原样传播
     *   （用户需看到拒绝，不得静默放行）；
     * - 命中 DENY policy 不是异常：返回 state=DENIED 的 [FlowInstanceResp]
     *   （会话已作废），由接线方挂到响应 flow 字段展示。
     *
     * @param flowToken 前端在 flow 会话创建时持有的会话令牌
     * @param membershipInternalId 已验证成员关系的内部雪花 id（登录面 user id 口径）
     * @param userInternalId 已验证用户内部 id（与 membership 内部 id 同口径，见
     *   IdentificationStageExecutor）
     * @return 推进后的 flow 会话状态（PENDING continuation / COMPLETED / DENIED）；
     *   flow 会话不存在或已过期时返回 null
     */
    fun recordPrimaryFactorLenient(
        flowToken: String,
        membershipInternalId: Long,
        userInternalId: Long,
    ): FlowInstanceResp?
}

/**
 * task-14 置空契约（修复轮 1 H1/M1，控制方裁决 (b)：flow_token 非空即选入 flow 契约，
 * 服务端硬强制）。
 *
 * 回填结果处于"登录未完成"状态——PENDING（需补 MFA）或 DENIED（策略拒绝）——时，
 * 接线端点的旧字段登录 token（token / access_token 等）必须置空：否则旧字段凭证
 * 使 MFA 补验可被绕过。COMPLETED（登录已完成）与 EXPIRED（降级为无 flow 的旧行为）
 * 保留旧字段。页面语义：旧字段空 + flow 字段 PENDING → 切 MFA 面板（Task 15 消费）。
 */
fun FlowInstanceResp.blocksLegacyLoginToken(): Boolean =
    state == net.uiam.authn.flow.domain.enums.FlowStateEnum.PENDING.name ||
        state == net.uiam.authn.flow.domain.enums.FlowStateEnum.DENIED.name
