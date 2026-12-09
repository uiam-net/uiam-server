package net.uiam.bridge.service

import net.uiam.bridge.domain.req.BridgeClaimReq
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.domain.resp.BridgeClaimResp
import net.uiam.bridge.domain.resp.IdentitySourceRotateSecretResp
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.resp.IdentitySourceResp

/**
 * ERP Sidecar 身份源生命周期服务（legacy ERP sidecar bridge 管理面）
 *
 * 供给 M2M 应用（凭据一次性返回）、密钥轮换、三阶段主权切换、实体接管与删除。
 * 仅消费 `type = erp_sidecar` 的身份源；非 sidecar 源的 CRUD 走
 * [net.uiam.core.service.identity.IIdentitySourceService]。
 *
 * @author UIAM Team
 */
interface IBridgeSourceLifecycleService {

    /**
     * 创建 ERP Sidecar 身份源（@Transactional）。
     *
     * - `space_uuid` 必填（sidecar 源必须绑定空间），解析为空间内部 id；
     * - 自动创建专用 M2M 应用（SERVICE + client_credentials + erp_sidecar 标签），
     *   明文凭据仅本次随 `sidecar_credentials` 返回；
     * - 源行以 `sovereignty_mode = erp_master` 落库；`writeback_enabled = true` 被拒绝
     *   （主权还在 ERP 源，不允许回写）。
     *
     * @param tenantId 租户内部 id
     * @param req 创建请求
     */
    fun createSidecarSource(tenantId: Long, req: IdentitySourceCreateReq): IdentitySourceResp

    /**
     * 轮换 Sidecar 密钥（双密钥重叠窗口）。新明文仅本次返回，源行只留明文后 4 位尾巴。
     */
    fun rotateSecret(sourceUuid: String): IdentitySourceRotateSecretResp

    /**
     * 三阶段主权切换（@Transactional）。
     *
     * 合法边：`erp_master→hybrid`、`hybrid→erp_master`、`hybrid→uiam_master`、
     * `uiam_master→hybrid`（需 force）；进入 uiam_master 时解锁该源全部绑定；
     * `writeback_enabled = true` 在切换前/后的 erp_master 模式下均被拒绝。
     */
    fun transitionSovereignty(sourceUuid: String, req: SovereigntyTransitionReq): IdentitySourceResp

    /**
     * 实体接管（仅 hybrid）：把绑定从源端托管切换为 UIAM 本地可写。
     *
     * @return 本次切换的绑定条数
     */
    fun claim(sourceUuid: String, req: BridgeClaimReq): BridgeClaimResp

    /**
     * 删除 Sidecar 身份源：仍有同步绑定时拒绝；否则停用绑定的 M2M 应用并软删源行。
     */
    fun deleteSource(sourceUuid: String)
}
