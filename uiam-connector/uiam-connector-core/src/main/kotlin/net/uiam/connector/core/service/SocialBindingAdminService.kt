package net.uiam.connector.core.service

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.PlatformTransactionManager
import org.springframework.transaction.TransactionDefinition
import org.springframework.transaction.support.TransactionTemplate
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService

/**
 * 社交身份批量绑定管理（integration-scenarios 016）
 *
 * 迁移期通道：外部身份源同步导出 "staffId ↔ wecom_userid" 清单后灌入，
 * 存量员工免逐人扫码。逐条幂等——已绑定同一人 = EXISTED；用户换绑（治理规则：
 * uiam 绑定跟随身份源同步）= 先解旧再绑新 REBOUND；冲突/成员不存在 = FAILED。
 * 单条失败不影响其余条目（迁移导入语义）：每条绑定各开一个独立事务，
 * 某条在事务内抛异常（唯一键冲突等）只回滚自己，不牵连其余条目。
 *
 * 绑定目标口径：`connector_social_bindings.user_id` 是成员所属 **identity 的内部 id**
 * （登录解析 / JIT 建户 / `/{type}/bind` 端点同口径），不是 membership id。
 *
 * @author UIAM Team
 */
@Service
open class SocialBindingAdminService(
    private val identityService: SocialIdentityService,
    private val membershipBaseService: IMembershipBaseService,
    private val membershipInternalService: IMembershipInternalService,
    transactionManager: PlatformTransactionManager,
) {

    private val logger = LoggerFactory.getLogger(SocialBindingAdminService::class.java)

    /**
     * 每条绑定各开一个独立事务（REQUIRES_NEW，R17）。
     *
     * 此前整批一个 `@Transactional`：某条在事务内抛异常会把共享事务标记为仅回滚，
     * 外层 catch 虽然记下 FAILED 并继续，提交时整批仍被回滚并以 500 结束——
     * 「单条失败不影响其余」对抛异常的条目不成立。
     * 用 REQUIRES_NEW 而非 REQUIRED：将来即使有调用方把 [batchBind] 包进外层事务，条目之间也互不牵连。
     */
    private val perItemTransaction: TransactionTemplate = TransactionTemplate(transactionManager).apply {
        propagationBehavior = TransactionDefinition.PROPAGATION_REQUIRES_NEW
    }

    data class BatchItem(
        /** 第三方用户标识（如企微 userid） */
        val externalId: String,
        /** 目标成员 uuid（与 username 二选一） */
        val membershipUuid: String? = null,
        /** 目标成员登录标识（username/email/phone，租户内三段匹配；与 membershipUuid 二选一） */
        val username: String? = null
    )

    data class BatchResult(
        val externalId: String,
        /** BOUND / EXISTED / REBOUND / FAILED */
        val status: String,
        val membershipUuid: String? = null,
        val reason: String? = null
    )

    /** 单条绑定上限（防误传全量通讯录；更大规模走分批调用） */
    companion object {
        private const val MAX_BATCH_SIZE = 500
    }

    open fun batchBind(
        tenantId: Long,
        connectorType: String,
        items: List<BatchItem>
    ): List<BatchResult> {
        throwError(should = items.isEmpty(), errorCode = ErrorCodeEnum.VALIDATION_ERROR, "绑定清单不能为空")
        throwError(
            should = items.size > MAX_BATCH_SIZE,
            errorCode = ErrorCodeEnum.VALIDATION_ERROR,
            "单批最多 %d 条，请分批调用",
            MAX_BATCH_SIZE,
        )

        return items.map { item ->
            try {
                // 回调恒返回非空结果，execute 不会给出 null；Elvis 右侧只为满足类型
                perItemTransaction.execute<BatchResult> { bindOne(tenantId, connectorType, item) }
                    ?: BatchResult(item.externalId, "FAILED", reason = "绑定事务未返回结果")
            } catch (e: Exception) {
                // execute 已对该条的独立事务回滚；其余条目各自提交，互不影响
                logger.warn("Batch bind failed: externalId={}, reason={}", item.externalId, e.message)
                BatchResult(item.externalId, "FAILED", reason = e.message)
            }
        }
    }

    private fun bindOne(tenantId: Long, connectorType: String, item: BatchItem): BatchResult {
        if (item.externalId.isNullOrBlank()) {
            return BatchResult(item.externalId, "FAILED", reason = "externalId 不能为空")
        }

        // 目标成员解析：uuid 优先，其次租户内三段匹配（014 契约）。
        // uuid 分支显式校验租户：绑定目标 identity 是全局的，他租户成员绝不可被预绑定
        // （仓储已按 RequestContext 租户过滤，这里兜底上下文缺失/非请求线程的调用）。
        val membership = when {
            !item.membershipUuid.isNullOrBlank() ->
                membershipBaseService.getByUuid(item.membershipUuid)
                    ?.takeIf { it.internalTenantId == tenantId }
                    ?.let { resp ->
                        resp.internalId?.let { internalId ->
                            MembershipRef(internalId, resp.id, resp.internalIdentityId)
                        }
                    }
            !item.username.isNullOrBlank() ->
                membershipInternalService.getByIdentifierInTenant(tenantId, item.username)?.let {
                    it.id?.let { internalId -> MembershipRef(internalId, it.uuid, it.identityId) }
                }
            else -> null
        } ?: return BatchResult(
            item.externalId, "FAILED",
            membershipUuid = item.membershipUuid,
            reason = "成员不存在（membershipUuid/username 未命中本租户）"
        )

        // 绑定目标必须是 identity id：写成 membership.id 会让预绑定的社交登录在
        // resolveIdentity 按 identity 解析时落空（R9）。
        val identityId = membership.identityId
            ?: return BatchResult(
                item.externalId, "FAILED", membershipUuid = membership.uuid,
                reason = "成员缺少关联身份（identity），无法绑定社交账号"
            )

        val externalConflict = identityService.findByProviderUserId(connectorType, item.externalId)
        if (externalConflict != null) {
            return when (externalConflict.userId) {
                identityId -> BatchResult(item.externalId, "EXISTED", membershipUuid = membership.uuid)
                // R9 修复前本通道写的是 membership id：同一清单重导时按 identity 口径重建
                membership.internalId -> rebuildLegacy(externalConflict, identityId, connectorType, item, membership)
                else -> BatchResult(
                    item.externalId, "FAILED", membershipUuid = membership.uuid,
                    reason = "该第三方账号已绑定其他成员"
                )
            }
        }

        // 成员已有同类型旧绑定 → 治理规则：绑定跟随同步侧，解旧绑新。
        // 同时探测修复前误以 membership id 落库的旧行：它与 identity 口径的绑定可能并存
        // （修复前自助绑定查不到误键行），不清掉会一直占着旧 externalId。
        val current = identityService.findByUserAndType(identityId, connectorType)
        val misKeyed = identityService.findByUserAndType(membership.internalId, connectorType)
            ?.takeIf { it.userId != identityId }
        if (current != null || misKeyed != null) {
            if (misKeyed != null) {
                val misKeyId = misKeyed.id
                    ?: return BatchResult(
                        item.externalId, "FAILED", membershipUuid = membership.uuid,
                        reason = "历史预绑定行缺少主键，请人工处理"
                    )
                identityService.deleteById(misKeyId)
            }
            identityService.rebind(identityId, connectorType, item.externalId)
            return BatchResult(item.externalId, "REBOUND", membershipUuid = membership.uuid)
        }

        identityService.bind(identityId, connectorType, SocialUserInfo(providerUserId = item.externalId))
        logger.info("Social binding created: connector={}, externalId={}, identityId={}", connectorType, item.externalId, identityId)
        return BatchResult(item.externalId, "BOUND", membershipUuid = membership.uuid)
    }

    /**
     * 修复前的批量预绑定把 membership id 写进了 user_id，登录按 identity id 解析不到。
     * 清掉误键行、按 identity 口径重建；对外仍是"已绑定同一人"（EXISTED）。
     * 该 identity 已有同类型绑定时不动数据、报 FAILED 交人工（唯一键 user_id + connector_type）。
     *
     * 误键行的识别依据：[SocialBindingAdminService.bindOne] 用「user_id 等于本成员的 membership id」判定，
     * 这依赖全仓单一雪花发生器——identity 与 membership 主键同源、两表 id 不相交。
     */
    private fun rebuildLegacy(
        legacy: SocialIdentityEntity,
        identityId: Long,
        connectorType: String,
        item: BatchItem,
        membership: MembershipRef
    ): BatchResult {
        if (identityService.findByUserAndType(identityId, connectorType) != null) {
            return BatchResult(
                item.externalId, "FAILED", membershipUuid = membership.uuid,
                reason = "成员已有同类型的其他绑定，历史预绑定未归位，请人工处理"
            )
        }
        val legacyId = legacy.id
            ?: return BatchResult(
                item.externalId, "FAILED", membershipUuid = membership.uuid,
                reason = "历史预绑定行缺少主键，请人工处理"
            )
        identityService.deleteById(legacyId)
        identityService.bind(identityId, connectorType, SocialUserInfo(providerUserId = item.externalId))
        logger.warn(
            "Legacy social binding rebuilt under identity: connector={}, externalId={}, membershipId={}, identityId={}",
            connectorType, item.externalId, membership.internalId, identityId
        )
        return BatchResult(item.externalId, "EXISTED", membershipUuid = membership.uuid)
    }

    private data class MembershipRef(
        val internalId: Long,
        val uuid: String?,
        /** 成员所属 identity 的内部 id——真正的绑定目标 */
        val identityId: Long?
    )
}
