package net.uiam.bridge.auth

import java.time.Duration
import java.util.concurrent.CompletionException
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.bridge.tunnel.BridgeTunnelMethods
import net.uiam.bridge.tunnel.BridgeTunnelRemoteException
import net.uiam.bridge.tunnel.BridgeTunnelRpc
import net.uiam.core.bridge.IPassThroughPasswordVerifier
import net.uiam.core.bridge.PassThroughVerifyResult
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.exception.businessProblem
import net.uiam.core.repository.IdentitySourceBindingRepository
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 透传认证口令校验实现（legacy ERP sidecar bridge）。
 *
 * 按成员的 USER 绑定找到启用透传认证（`pass_through_auth_enabled = true` 且源启用）
 * 的身份源（同源多个绑定取首个，按 source id 升序取第一个匹配源），经 Sidecar 反向
 * 隧道把 `{external_user_id, username, password}` 推给 adapter 做 `auth.verify_password`：
 * - 无匹配源 → [PassThroughVerifyResult.NOT_APPLICABLE]（走本地口令校验）；
 * - 应答 `verified == true` → VERIFIED；其余应答 / adapter 其他业务错误 → REJECTED；
 * - 隧道离线/超时/路由失败，或 adapter 报 `erp_unreachable`（legacy ERP 挂了而隧道在）→
 *   `ProblemException(identity_source_unreachable)`（503）原样上抛——不是凭据失败，
 *   调用方不得计入锁定/失败计数。
 *
 * RPC 载荷含明文口令：严禁入日志、异常消息或任何落库 payload（只记 membershipId /
 * sourceUuid / outcome）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class PassThroughPasswordVerifier(
    private val membershipRepository: MembershipRepository,
    private val bindingRepository: IdentitySourceBindingRepository,
    private val sourceRepository: IdentitySourceRepository,
    private val tunnelRpc: BridgeTunnelRpc,
) : IPassThroughPasswordVerifier {

    companion object {
        private val logger = LoggerFactory.getLogger(PassThroughPasswordVerifier::class.java)

        /** auth.verify_password 等待应答上限（adapter 侧代理 legacy ERP 校验） */
        val VERIFY_TIMEOUT: Duration = Duration.ofSeconds(5)

        /** adapter 错误码：legacy ERP 不可达（隧道在而 ERP 挂）——与隧道离线同折算 503 */
        const val ADAPTER_ERP_UNREACHABLE = "erp_unreachable"

        /** identity_identity_sources.status 启用值 */
        private const val SOURCE_STATUS_ENABLED = 1
    }

    override fun verify(membershipId: Long, rawPassword: String): PassThroughVerifyResult {
        // 登录链路的 RequestContext 可能为空或携带其他租户，候选 membership 的归属租户以
        // 自身行数据为准：雪花 PK 权威回查（服务端候选 id，非用户输入）。
        val membership = membershipRepository.findMembershipByIdUnscoped(membershipId)
        val tenantId = membership?.tenantId
        if (membership == null || tenantId == null) {
            logger.info("透传认证不适用: membershipId={}, outcome=NOT_APPLICABLE", membershipId)
            return PassThroughVerifyResult.NOT_APPLICABLE
        }

        // 绑定/源查询临时以 membership 自身租户为上下文（结束恢复），使仓储的
        // 显式 tenantId 参数与 andTenantIdIfScoped 双保险恒等价、跨租户候选不受请求上下文污染
        return runWithTenantId(tenantId) { verifyInTenant(membership, tenantId, rawPassword) }
    }

    // ========== private ==========

    private fun verifyInTenant(
        membership: MembershipEntity,
        tenantId: Long,
        rawPassword: String,
    ): PassThroughVerifyResult {
        val membershipId = requireNotNull(membership.id)
        val bindingsBySource = bindingRepository
            .findByInternalIdAcrossSources(tenantId, BridgeEntityType.USER, membershipId)
            .groupBy { it.sourceId }

        for (sourceId in bindingsBySource.keys.filterNotNull().sorted()) {
            val source = sourceRepository.findById(sourceId) ?: continue
            if (!source.passThroughAuthEnabled || source.status != SOURCE_STATUS_ENABLED) continue
            // D9：uiam_master 阶段 UIAM 是唯一事实源，不再回源验密——即使透传开关残留开启
            // 也必须跳过，隧道离线时不得再产生 503（无本地凭证 → invalid_credentials 走本地口径）
            if (source.sovereigntyMode == SovereigntyMode.UIAM_MASTER) continue
            val sourceUuid = source.uuid ?: continue
            val externalUserId = bindingsBySource[sourceId]?.first()?.externalId

            val result = requestVerify(
                sourceUuid = sourceUuid,
                payload = mapOf(
                    "external_user_id" to externalUserId,
                    "username" to membership.username,
                    "password" to rawPassword,
                ),
            )
            logger.info(
                "透传认证完成: membershipId={}, source={}, outcome={}", membershipId, sourceUuid, result
            )
            return result
        }

        logger.info("透传认证不适用: membershipId={}, outcome=NOT_APPLICABLE", membershipId)
        return PassThroughVerifyResult.NOT_APPLICABLE
    }

    /**
     * 发起 RPC 并 join（解包 CompletionException）：payload/ProblemException/
     * BridgeTunnelRemoteException 三种结果见 [BridgeTunnelRpc.request]。
     */
    private fun requestVerify(sourceUuid: String, payload: Map<String, Any?>): PassThroughVerifyResult {
        val future = tunnelRpc.request(sourceUuid, BridgeTunnelMethods.AUTH_VERIFY_PASSWORD, payload, VERIFY_TIMEOUT)
        val answer = try {
            future.join()
        } catch (ex: CompletionException) {
            val cause = ex.cause ?: throw ex
            when (cause) {
                is ProblemException -> throw cause
                is BridgeTunnelRemoteException -> {
                    if (cause.code == ADAPTER_ERP_UNREACHABLE) {
                        throw businessProblem(
                            ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE,
                            "legacy ERP 不可达: ${cause.message}",
                        )
                    }
                    // adapter 其他业务失败 = 口令校验拒绝（code/message 为 adapter 原样值）
                    return PassThroughVerifyResult.REJECTED
                }
                else -> throw cause
            }
        }
        return if (answer["verified"] == true) PassThroughVerifyResult.VERIFIED else PassThroughVerifyResult.REJECTED
    }
}
