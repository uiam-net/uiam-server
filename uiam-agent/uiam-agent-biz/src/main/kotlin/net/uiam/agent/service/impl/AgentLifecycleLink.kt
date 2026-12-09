package net.uiam.agent.service.impl

/**
 * AIC → Agent lifecycle 同步链路（C.2.1 撤销矩阵的 AIC→lifecycle 方向）
 *
 * 旧 AIC 登记服务（[AgentIdentityServiceImpl]）在 aicStatus 流转
 * （suspend/resume/revoke）后调用本接口，由 [AgentServiceImpl] 按
 * `syncFromAic` 矩阵强制同步 lifecycle 并联动断流：
 * - REVOKED → RETIRED（停应用 + 停 SA membership）；
 * - SUSPENDED / REJECTED → SUSPENDED（停应用）；
 * - REGISTERED / PENDING → 无 lifecycle 变更。
 *
 * 注入侧为可空构造参数（无候选 bean 时为 null，保旧单测直接构造编译）。
 *
 * @author UIAM Team
 * @since 2026-09-06
 */
interface AgentLifecycleLink {

    /**
     * AIC 状态流转后的 lifecycle 同步入口。
     *
     * @param uuid agent 登记行 uuid（AIC 登记行与 lifecycle 同行）
     * @param toStatus 流转后的 aicStatus（PENDING/REGISTERED/REJECTED/SUSPENDED/REVOKED）
     */
    fun onAicTransition(uuid: String, toStatus: String)
}
