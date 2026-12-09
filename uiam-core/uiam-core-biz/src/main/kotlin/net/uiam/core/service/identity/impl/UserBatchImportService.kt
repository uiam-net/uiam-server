package net.uiam.core.service.identity.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.UserBatchImportReq
import net.uiam.core.domain.resp.UserBatchImportResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceQuotaService
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 存量用户批量导入服务（迁移期专用）
 *
 * 面向"外部系统整体平移存量账号"的场景（对位邀请制通道：邀请制假设"人自己来"，
 * 批量导入假设"存量账号整体迁入"）。幂等键 = external_id（租户内唯一），
 * 重放时已存在的条目返回 EXISTED 而非报错，供迁移脚本对账重试。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
@Service
class UserBatchImportService(
    private val membershipInternalService: IMembershipInternalService,
    private val membershipRepository: MembershipRepository,
    private val quotaService: ISpaceQuotaService,
    private val credentialBaseService: ICredentialBaseService
) {
    private val logger = LoggerFactory.getLogger(javaClass)

    companion object {
        /** 与 ISpaceQuotaService 的约定一致：-1 表示无限制 */
        private const val UNLIMITED_QUOTA = -1

        const val STATUS_CREATED = "CREATED"
        const val STATUS_EXISTED = "EXISTED"
        const val STATUS_FAILED = "FAILED"
    }

    fun batchImport(tenantId: Long, spaceId: Long, items: List<UserBatchImportReq>): UserBatchImportResp {
        if (items.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "导入清单不能为空")
        }

        preflightQuota(tenantId, items)

        val results = items.map { importOne(tenantId, spaceId, it) }
        val created = results.count { it.status == STATUS_CREATED }
        val existed = results.count { it.status == STATUS_EXISTED }
        val failed = results.count { it.status == STATUS_FAILED }

        logger.info(
            "批量导入用户完成: tenantId={}, total={}, created={}, existed={}, failed={}",
            tenantId, results.size, created, existed, failed
        )
        return UserBatchImportResp(
            total = results.size,
            created = created,
            existed = existed,
            failed = failed,
            items = results
        )
    }

    /** 配额预检：预估本次新建条数，不足则在开始前整体拒绝（而非中途失败留下半批数据）。 */
    private fun preflightQuota(tenantId: Long, items: List<UserBatchImportReq>) {
        val maxUsers = quotaService.getMaxUsers(tenantId)
        if (maxUsers == UNLIMITED_QUOTA) return

        val pendingCreate = items.count {
            membershipInternalService.getByExternalId(tenantId, it.externalId) == null
        }
        if (pendingCreate == 0) return

        val current = membershipRepository.countActiveMembershipsByTenant(tenantId)
        if (current + pendingCreate > maxUsers) {
            throwError(
                ErrorCodeEnum.QUOTA_EXCEEDED,
                "用户配额不足：当前 %d + 本次新建 %d 超过上限 %d，请先调高 quota.max_users 再重试",
                current, pendingCreate, maxUsers
            )
        }
    }

    /**
     * 单条导入：external_id 已存在 → EXISTED（幂等重放）；
     * 业务异常（用户名/邮箱/手机号冲突等）→ FAILED 带原因，不中断其余条目。
     */
    private fun importOne(
        tenantId: Long,
        spaceId: Long,
        item: UserBatchImportReq
    ): UserBatchImportResp.Item {
        membershipInternalService.getByExternalId(tenantId, item.externalId)?.let { existing ->
            return UserBatchImportResp.Item(
                externalId = item.externalId,
                username = existing.username,
                status = STATUS_EXISTED,
                membershipId = existing.uuid
            )
        }

        return try {
            val membership = membershipInternalService.createWithProfile(
                tenantId = tenantId,
                spaceId = spaceId,
                username = item.username,
                email = item.email?.takeIf { it.isNotBlank() },
                phone = item.phone?.takeIf { it.isNotBlank() },
                displayName = item.displayName,
                memberType = item.memberType?.takeIf { it.isNotBlank() }
                    ?: net.uiam.core.domain.entity.MembershipEntity.MEMBER_TYPE_STANDARD,
                externalId = item.externalId
            )
            item.password?.takeIf { it.isNotBlank() }?.let { password ->
                credentialBaseService.createPasswordCredentialForMembership(
                    membershipId = membership.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "membership id 缺失"),
                    tenantId = tenantId,
                    identifier = item.username,
                    password = password
                )
            }
            UserBatchImportResp.Item(
                externalId = item.externalId,
                username = item.username,
                status = STATUS_CREATED,
                membershipId = membership.uuid
            )
        } catch (e: ProblemException) {
            logger.warn(
                "批量导入单条失败: tenantId={}, externalId={}, username={}, code={}, reason={}",
                tenantId, item.externalId, item.username, e.code, e.message
            )
            UserBatchImportResp.Item(
                externalId = item.externalId,
                username = item.username,
                status = STATUS_FAILED,
                message = e.message
            )
        }
    }
}
