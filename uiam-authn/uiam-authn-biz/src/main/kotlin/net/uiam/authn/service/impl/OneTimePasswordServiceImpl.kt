package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.domain.resp.OneTimePasswordResp
import net.uiam.authn.onetime.OneTimePasswordGenerator
import net.uiam.authn.onetime.OneTimePasswordMarker
import net.uiam.authn.onetime.OneTimePasswordMarkerCodec
import net.uiam.authn.repository.CredentialRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.ILoginAttemptTracker
import net.uiam.authn.service.IOneTimePasswordService
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.constant.UiamConstants.CredentialStatus
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import java.time.OffsetDateTime

/**
 * 一次性密码服务实现（HR 签发重置密码流，D2/D3/D4/D6/D7）。
 *
 * - 签发：`SecureRandom` 生成（[OneTimePasswordGenerator]，D3），落 BCrypt hash +
 *   `secret_metadata` 24 小时有效期标记（D1/D4）；无凭证行新建、有则替换哈希与标记（D2）。
 * - 改密（D6）：凭证必须带未过期标记且一次性密码匹配（否则按登录失败计数并统一答
 *   `invalid_credentials`，D4 同口径）；新密码过空间密码策略、不等于一次性密码；
 *   成功经 [ICredentialBaseService.updatePassword] 写入——该漏斗同时清除标记（D7）。
 *
 * 明文 / hash 不进日志、异常消息与审计（秘密卫生硬规则）。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
@Service
open class OneTimePasswordServiceImpl(
    private val credentialStore: CredentialRepository,
    private val credentialBaseService: ICredentialBaseService,
    private val tenantService: ITenantBaseService,
    private val membershipInternalService: IMembershipInternalService,
    private val membershipRepository: MembershipRepository,
    private val spaceService: ISpaceService,
    private val spacePasswordPolicyService: ISpacePasswordPolicyService,
    private val loginAttemptTracker: ILoginAttemptTracker,
) : IOneTimePasswordService {

    private val logger = LoggerFactory.getLogger(OneTimePasswordServiceImpl::class.java)

    @Transactional
    override fun issueForMembership(
        membershipId: Long,
        tenantId: Long,
        identifier: String,
        issuedByMembershipUuid: String?,
    ): OneTimePasswordResp {
        logger.info("签发一次性密码: membershipId={}, tenantId={}, identifier=[{}]", membershipId, tenantId, identifier)

        val plain = OneTimePasswordGenerator.generate(identifier)
        val now = OffsetDateTime.now()
        val expiresAt = now.plusHours(VALIDITY_HOURS)
        val marker = OneTimePasswordMarker(
            issuedAt = now,
            expiresAt = expiresAt,
            issuedBy = issuedByMembershipUuid,
            reason = OneTimePasswordMarkerCodec.REASON_HR_ISSUED,
        )

        val existing = credentialStore.findByMembershipId(membershipId, CredentialEntity.TYPE_PASSWORD)
        if (existing != null && existing.id != null) {
            // 有凭证行：签发即替换（D2）——哈希与标记重写，且落为 ACTIVE 可用凭证
            // （评审裁定：HR 意图是可用密码，存量行即使被停用/撤销也一并复活，不保留旧状态）
            existing.secretHash = PasswordUtils.genHashPassword(plain, CredentialBaseServiceImpl.PASSWORD_HASH_COST)
            existing.secretMetadata = OneTimePasswordMarkerCodec.write(marker)
            existing.status = CredentialStatus.ACTIVE
            existing.deletedAt = null
            existing.updatedAt = now
            credentialStore.update(existing)
        } else {
            // 无凭证行：新建（identifier / tenantId 取自成员，D2/D8 同口径）
            credentialStore.insert(
                CredentialEntity(
                    membershipId = membershipId,
                    tenantId = tenantId,
                    scopeType = CredentialEntity.SCOPE_TENANT,
                    credentialType = CredentialEntity.TYPE_PASSWORD,
                    identifier = identifier,
                    secretHash = PasswordUtils.genHashPassword(plain, CredentialBaseServiceImpl.PASSWORD_HASH_COST),
                    secretMetadata = OneTimePasswordMarkerCodec.write(marker),
                    isPrimary = true,
                    status = CredentialStatus.ACTIVE,
                    createdAt = now,
                    updatedAt = now,
                )
            )
        }

        logger.info("一次性密码签发完成: membershipId={}, expiresAt={}", membershipId, expiresAt)
        return OneTimePasswordResp(password = plain, expiresAt = expiresAt)
    }

    override fun changePasswordWithOneTimePassword(
        tenantCode: String?,
        identifier: String,
        oneTimePassword: String,
        newPassword: String,
    ) {
        logger.info("一次性密码改密请求: tenantCode={}, identifier=[{}]", tenantCode, identifier)

        // 1. 定位目标成员与租户
        val membership: MembershipEntity
        val tenantInternalId: Long
        if (!tenantCode.isNullOrBlank()) {
            // 1a. 显式租户（未知名/禁用租户与既有 reset/confirm 同口径 TENANT_NOT_FOUND / TENANT_DISABLED）
            val tenant = tenantService.getByCode(tenantCode)
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")
            if (tenant.status != 1) {
                throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用")
            }
            tenantInternalId = tenant.internalId
                ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

            // 成员（username → email → phone；未命中按凭据错误统一口径并计入锁定）
            membership = resolveMembership(tenantInternalId, identifier) ?: run {
                onInvalidAttempt(identifier)
                throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
            }
        } else {
            // 1b. wire 未携带 tenant_code：与账密登录无租户标识的候选发现同口径——
            // username/email/phone 跨租户并集、仅 active、过滤禁用/过期租户、按租户去重
            val candidates = resolveCandidatesAcrossTenants(identifier)
            when {
                candidates.isEmpty() -> {
                    onInvalidAttempt(identifier)
                    throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
                }
                candidates.size > 1 ->
                    throwError(
                        ErrorCodeEnum.VALIDATION_ERROR,
                        "标识符对应多个租户的成员，请提供 tenant_code 以定位目标租户",
                    )
            }
            val single = candidates.single()
            membership = single.first
            tenantInternalId = single.second
        }

        // 2. 凭证：存在 + 启用 + 带未过期标记 + 一次性密码匹配
        //    （D6：无标记 / 已过期 / 不匹配一律 invalid_credentials，D4 同口径并计入锁定）
        val membershipId = membership.id
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "成员关系不存在")
        val credential = credentialStore.findByMembershipId(membershipId, CredentialEntity.TYPE_PASSWORD)
        val marker = OneTimePasswordMarkerCodec.read(credential?.secretMetadata)
        val oneTimeMatches = credential != null &&
            credential.isActive() &&
            !credential.secretHash.isNullOrBlank() &&
            marker != null &&
            !marker.isExpired() &&
            PasswordUtils.checkPassword(oneTimePassword, credential.secretHash)

        if (!oneTimeMatches) {
            onInvalidAttempt(identifier)
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "用户名或密码错误")
        }

        // 3. 新密码 ≠ 一次性密码（D6；一次性密码本身已验明，属改密策略问题，不计登录失败）
        if (newPassword == oneTimePassword) {
            throwError(ErrorCodeEnum.PASSWORD_SAME_AS_OLD, "新密码不能与一次性密码相同")
        }

        // 4. 空间密码策略（回退链同 reset/confirm：default → portal → 租户首个活跃空间）
        val space = resolveTenantSpaceWithFallback(spaceService, tenantInternalId, null)
        val policy = spacePasswordPolicyService.getPolicy(space.internalId)
        val validationResult = policy.validate(newPassword, membership.username ?: "")
        if (!validationResult.valid) {
            throwError(ErrorCodeEnum.PASSWORD_POLICY_VIOLATION, validationResult.errors.joinToString("; "))
        }

        // 5. 写入新哈希并清除标记（D7 漏斗：updatePassword 统一清 secret_metadata）
        credentialBaseService.updatePassword(
            credential.id?.toString()
                ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "密码凭证UUID不存在"),
            newPassword,
        )
        logger.info("一次性密码改密成功: membershipId={}", membership.id)
    }

    // ================================ private ================================

    private fun resolveMembership(tenantId: Long, identifier: String): MembershipEntity? =
        membershipInternalService.getByIdentifierInTenant(tenantId, identifier)
            ?: membershipInternalService.getByTenantAndEmail(tenantId, identifier)
            ?: membershipInternalService.getByTenantAndPhone(tenantId, identifier)

    /**
     * wire 未携带 tenant_code 的成员候选解析（与 CrossTenantCredentialDiscovery 同口径）：
     * username/email/phone 跨租户并集 → 仅 active → 过滤禁用/过期租户 → 按租户去重。
     *
     * @return (成员, 租户内部 id) 候选对
     */
    private fun resolveCandidatesAcrossTenants(identifier: String): List<Pair<MembershipEntity, Long>> =
        (
            membershipRepository.listMembershipsByUsername(identifier) +
                membershipRepository.listMembershipsByEmail(identifier) +
                membershipRepository.listMembershipsByPhone(identifier)
            )
            .distinctBy { it.id }
            .filter { it.isActive() }
            .mapNotNull { membership ->
                val tenantId = membership.tenantId ?: return@mapNotNull null
                val tenant = tenantService.getById(tenantId) ?: return@mapNotNull null
                val expireTime = tenant.expireTime
                if (tenant.status != 1 || (expireTime != null && expireTime.isBefore(java.time.LocalDateTime.now()))) {
                    return@mapNotNull null
                }
                membership to tenantId
            }
            .distinctBy { it.second }

    /** 凭据类失败收口：计入现有登录失败锁定（D6），不泄露具体原因。 */
    private fun onInvalidAttempt(identifier: String) {
        runCatching { loginAttemptTracker.loginFailed(identifier) }
            .onFailure { logger.warn("一次性密码改密失败计数失败: identifier=[{}], err={}", identifier, it.message) }
    }

    private companion object {
        /** D4：有效期 24 小时 */
        const val VALIDITY_HOURS = 24L
    }
}
