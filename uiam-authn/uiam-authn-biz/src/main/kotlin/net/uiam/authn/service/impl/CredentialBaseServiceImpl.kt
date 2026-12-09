package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.entity.CredentialEntity
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.authn.domain.resp.CredentialResp
import net.uiam.authn.onetime.OneTimePasswordMarkerCodec
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.core.bridge.IPassThroughPasswordVerifier
import net.uiam.core.bridge.PassThroughVerifyResult
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.constant.UiamConstants.CredentialStatus
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import tech.zhenbei.unilibs.common.util.encrypt.PasswordUtils
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime

@Service
open class CredentialBaseServiceImpl(
    private val credentialStore: CredentialRepository,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val eventPublisher: ApplicationEventPublisher,
    // legacy ERP sidecar bridge：透传验密端口。可空默认（Task 3 ISourceManagedGuard 先例）——
    // 无 bridge 模块装配时零开销退化为纯本地校验；authn-biz 只见 core-api 端口，
    // 实现在 bridge-biz，不得引入对 bridge-biz 的依赖
    private val passThroughVerifier: ObjectProvider<IPassThroughPasswordVerifier>? = null
) : ICredentialBaseService {

    companion object {
        private val logger = LoggerFactory.getLogger(CredentialBaseServiceImpl::class.java)

        /**
         * 新签发/重 hash 的 BCrypt 成本因子。OWASP 当前基线为 ≥10，2026 起新部署取 12；
         * 存量 cost 10 的 hash 在登录验证成功时透明升级（见 rehashIfNeeded）。
         */
        const val PASSWORD_HASH_COST = 12
    }

    private fun CredentialEntity.toResp(): CredentialResp = CredentialResp(
        id = uuid,
        internalId = id,
        membershipId = membershipId?.let { membershipRepository.findMembershipUuidById(it) },
        internalMembershipId = membershipId,
        tenantId = tenantId?.let { tid -> tenantRepository.findTenantById(tid)?.uuid },
        internalTenantId = tenantId,
        scopeType = scopeType,
        credentialType = credentialType,
        identifier = identifier,
        isPrimary = isPrimary,
        expiresAt = expiresAt,
        lastUsedAt = lastUsedAt,
        status = status,
        createdAt = createdAt,
        updatedAt = updatedAt
    )

    override fun getById(id: Long): CredentialResp? {
        return credentialStore.findById(id)?.toResp()
    }

    @Transactional
    override fun update(id: Long, secretHash: String?): CredentialResp {
        val existing = credentialStore.findById(id)
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "凭证不存在: $id")

        if (existing.deletedAt != null) {
            throwError(ErrorCodeEnum.CREDENTIAL_INVALID, "凭证已删除")
        }

        if (secretHash != null) {
            existing.secretHash = secretHash
            // 写哈希即替换凭证：无条件清一次性密码标记（与 updatePassword 漏斗同口径，D7）
            existing.secretMetadata = null
        }
        existing.updatedAt = OffsetDateTime.now()

        credentialStore.update(existing)
        return existing.toResp()
    }

    @Transactional
    override fun delete(id: Long) {
        val existing = credentialStore.findById(id)
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "凭证不存在: $id")

        existing.deletedAt = OffsetDateTime.now()
        existing.updatedAt = OffsetDateTime.now()
        credentialStore.update(existing)
    }

    override fun verifyPassword(
        identifier: String,
        password: String,
        credentialType: String,
        tenantId: Long?
    ): CredentialResp? {
        logger.info("密码验证开始: identifier=[{}], credentialType={}, tenantId={}", identifier, credentialType, tenantId)

        val credentials = credentialStore.findByIdentifierAndType(identifier, credentialType, tenantId)
        val activeCredentials = credentials.filter { it.isActive() }

        for (credential in activeCredentials) {
            if (credential.secretHash != null) {
                val isMatch = PasswordUtils.checkPassword(password, credential.secretHash!!)
                if (isMatch) {
                    logger.info("密码验证成功，凭证ID: {}", credential.id)
                    val credentialIdentifier = credential.uuid ?: credential.id?.toString()
                    if (credentialIdentifier != null) {
                        markAsUsed(credentialIdentifier)
                    }
                    return credential.toResp()
                }
            }
        }

        logger.warn("密码验证失败：所有凭证都不匹配")
        return null
    }

    @Transactional
    override fun updatePassword(credentialId: String, newPassword: String): CredentialResp {
        val validationResult = PasswordUtils.validatePassword(newPassword)
        if (!validationResult.isValid) {
            throwError(
                ErrorCodeEnum.PASSWORD_POLICY_VIOLATION,
                "密码不符合安全要求: ${validationResult.suggestions.joinToString(", ")}"
            )
        }

        val credential = credentialStore.findByUuidOrId(credentialId)
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "凭证不存在: $credentialId")

        if (credential.credentialType != CredentialEntity.TYPE_PASSWORD) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "只能更新密码类型凭证")
        }

        if (!credential.isActive()) {
            throwError(ErrorCodeEnum.CREDENTIAL_INVALID, "凭证不可用")
        }

        if (credential.secretHash != null) {
            val isSameAsOld = PasswordUtils.checkPassword(newPassword, credential.secretHash!!)
            if (isSameAsOld) {
                throwError(ErrorCodeEnum.PASSWORD_SAME_AS_OLD, "新密码不能与当前密码相同")
            }
        }

        credential.secretHash = PasswordUtils.genHashPassword(newPassword, PASSWORD_HASH_COST)
        // D7：任何写密码的路径都清除一次性密码标记——updatePassword 是管理员重置 /
        // 自助 reset/confirm / PUT profile/password 三条入口的唯一漏斗；PASSWORD 凭证
        // 的 secret_metadata 今天只承载该标记，写密码即写 null
        credential.secretMetadata = null
        credential.updatedAt = OffsetDateTime.now()
        credentialStore.update(credential)
        // account-anomaly S3：自助改密/忘记密码重置/管理员重置四条入口的唯一漏斗，成功即发布
        runCatching {
            eventPublisher.publishEvent(
                AccountSecurityChangedEvent(
                    changeType = "PASSWORD_CHANGED",
                    userId = credential.membershipId,
                    username = credential.identifier,
                    operatorId = RequestContext.getUserId(),
                    operatorUsername = RequestContext.getUsername().ifBlank { null },
                    detail = null,
                    tenantId = credential.tenantId
                )
            )
        }.onFailure {
            logger.warn("账号安全变更事件发布失败: credentialId={}, err={}", credentialId, it.message)
        }
        return credential.toResp()
    }

    @Transactional
    override fun revoke(credentialId: String) {
        val credential = credentialStore.findByUuidOrId(credentialId)
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "凭证不存在: $credentialId")

        credential.status = CredentialStatus.REVOKED
        credential.updatedAt = OffsetDateTime.now()
        credentialStore.update(credential)
    }

    @Transactional
    override fun markAsUsed(credentialId: String) {
        val credential = credentialStore.findByUuidOrId(credentialId) ?: return

        credential.lastUsedAt = OffsetDateTime.now()
        credential.updatedAt = OffsetDateTime.now()
        credentialStore.update(credential)
    }

    @Transactional
    override fun createPasswordCredentialForMembership(
        membershipId: Long,
        tenantId: Long,
        identifier: String,
        password: String?
    ): CredentialResp {
        logger.info(
            "创建密码凭证(Membership): membershipId={}, tenantId={}, identifier=[{}]",
            membershipId, tenantId, identifier
        )

        val passwordHash = if (!password.isNullOrBlank()) {
            if (password.length < 6) {
                throwError(ErrorCodeEnum.PASSWORD_POLICY_VIOLATION, "密码长度不能少于6位")
            }
            val hash = PasswordUtils.genHashPassword(password, PASSWORD_HASH_COST)
            if (!PasswordUtils.checkPassword(password, hash)) {
                throw IllegalStateException("密码加密验证失败")
            }
            hash
        } else {
            null
        }

        val existingEntity = credentialStore.findByMembershipId(membershipId, CredentialEntity.TYPE_PASSWORD)
        if (existingEntity != null && existingEntity.isActive()) {
            throwError(ErrorCodeEnum.RESOURCE_ALREADY_EXISTS, "该成员关系已存在密码凭证")
        }

        val now = OffsetDateTime.now()
        val entity = CredentialEntity(
            membershipId = membershipId,
            tenantId = tenantId,
            scopeType = CredentialEntity.SCOPE_TENANT,
            credentialType = CredentialEntity.TYPE_PASSWORD,
            identifier = identifier,
            secretHash = passwordHash,
            isPrimary = true,
            status = CredentialStatus.ACTIVE,
            createdAt = now,
            updatedAt = now
        )

        credentialStore.insert(entity)
        logger.info("密码凭证(Membership)创建成功: credentialId={}, membershipId={}", entity.id, membershipId)
        return entity.toResp()
    }

    override fun getByMembershipId(membershipId: Long, credentialType: String): CredentialResp? {
        return credentialStore.findByMembershipId(membershipId, credentialType)?.toResp()
    }

    override fun verifyPasswordForMembership(membershipId: Long, rawPassword: String): Boolean {
        logger.info("密码验证(Membership): membershipId={}", membershipId)

        val credential = credentialStore.findByMembershipId(membershipId, CredentialEntity.TYPE_PASSWORD)
        // 可用 = 启用 且 密文非空；无可用凭证（ERP 同步成员无本地口令）→ legacy ERP 透传验密
        if (credential == null || !credential.isActive() || credential.secretHash.isNullOrBlank()) {
            logger.info("密码验证(Membership): 本地无可用口令凭证, membershipId={}, 尝试透传认证", membershipId)
            return verifyViaPassThrough(membershipId, rawPassword) == PassThroughVerifyResult.VERIFIED
        }

        val isMatch = PasswordUtils.checkPassword(rawPassword, credential.secretHash!!)
        if (isMatch) {
            // D5：一次性密码正确 → 所有登录入口统一 403 password_change_required，
            // 不发令牌、不计登录失败（异常码 ≠ invalid_credentials，计数方天然跳过）；
            // D4：标记过期 → 按普通「用户名或密码错误」处理（视同不匹配）
            if (oneTimePasswordPending(credential)) {
                throwError(ErrorCodeEnum.PASSWORD_CHANGE_REQUIRED, "首次登录必须先修改密码，请使用一次性密码完成改密")
            }
            if (oneTimePasswordExpired(credential)) {
                logger.warn("密码验证(Membership)失败：一次性密码已过期, credentialId={}", credential.id)
                return false
            }
            logger.info("密码验证(Membership)成功, credentialId={}", credential.id)
            val credentialIdentifier = credential.uuid ?: credential.id?.toString()
            if (credentialIdentifier != null) {
                markAsUsed(credentialIdentifier)
            }
            rehashIfNeeded(credential, rawPassword)
        } else {
            logger.warn("密码验证(Membership)失败：密码不匹配, credentialId={}", credential.id)
        }

        return isMatch
    }

    override fun verifyPasswordAcrossMemberships(
        membershipIds: List<Long>,
        rawPassword: String
    ): List<Long> {
        if (membershipIds.isEmpty()) {
            return emptyList()
        }

        // 一次查询取全部候选凭证，按传入顺序逐个 bcrypt 比对
        val credentials = credentialStore.findByMembershipIdsAndType(membershipIds, CredentialEntity.TYPE_PASSWORD)
            .filter { it.isActive() && !it.secretHash.isNullOrBlank() }
            .associateBy { it.membershipId }

        val matched = mutableListOf<Long>()
        for (membershipId in membershipIds) {
            val credential = credentials[membershipId] ?: continue
            val hash = credential.secretHash ?: continue
            if (PasswordUtils.checkPassword(rawPassword, hash)) {
                // D5：批量候选中任一命中带未过期一次性标记 → 统一 403（不发令牌/不进选择态）；
                // D4：过期标记的命中按普通「用户名或密码错误」处理（跳过该候选）
                if (oneTimePasswordPending(credential)) {
                    throwError(ErrorCodeEnum.PASSWORD_CHANGE_REQUIRED, "首次登录必须先修改密码，请使用一次性密码完成改密")
                }
                if (oneTimePasswordExpired(credential)) {
                    logger.warn("密码验证(批量)失败：一次性密码已过期, membershipId={}", membershipId)
                    continue
                }
                logger.info("密码验证(批量)成功, membershipId={}, credentialId={}", membershipId, credential.id)
                val credentialIdentifier = credential.uuid ?: credential.id?.toString()
                if (credentialIdentifier != null) {
                    markAsUsed(credentialIdentifier)
                }
                rehashIfNeeded(credential, rawPassword)
                matched.add(membershipId)
            }
        }

        if (matched.isEmpty()) {
            // 本地全部落空 → 无可用凭证的候选按传入顺序做 legacy ERP 透传验密：
            // VERIFIED 即止；REJECTED / NOT_APPLICABLE 继续；identity_source_unreachable
            // 记住并继续（后续可达候选仍有机会），全部落空且有不可达候选时重抛 503——
            // 不折算为「密码错误」，也不计入凭据失败
            var unreachable: ProblemException? = null
            for (membershipId in membershipIds) {
                if (credentials[membershipId] != null) continue
                try {
                    if (verifyViaPassThrough(membershipId, rawPassword) == PassThroughVerifyResult.VERIFIED) {
                        matched.add(membershipId)
                        break
                    }
                } catch (ex: ProblemException) {
                    if (ex.code == ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE.problemCode) {
                        unreachable = ex
                        continue
                    }
                    throw ex
                }
            }
            if (matched.isEmpty() && unreachable != null) {
                throw unreachable
            }
            if (matched.isEmpty()) {
                logger.warn("密码验证(批量)失败：{} 个候选凭证均不匹配", membershipIds.size)
            }
        }
        return matched
    }

    /**
     * legacy ERP 透传验密兜底：无 verifier 装配（如未启用 bridge 模块）→ NOT_APPLICABLE；
     * VERIFIED 即把同一明文迁移成本地 BCrypt（[migrateLegacyPassword]），后续登录不再依赖 ERP。
     * identity_source_unreachable 以 ProblemException(503) 原样上抛（不折算凭据失败）。
     */
    private fun verifyViaPassThrough(membershipId: Long, rawPassword: String): PassThroughVerifyResult {
        val verifier = passThroughVerifier?.ifAvailable
            ?: return PassThroughVerifyResult.NOT_APPLICABLE
        val result = verifier.verify(membershipId, rawPassword)
        if (result == PassThroughVerifyResult.VERIFIED) {
            migrateLegacyPassword(membershipId, rawPassword)
        }
        return result
    }

    /**
     * D5：口令正确但凭证带未过期的一次性密码标记 → 登录入口统一答
     * [ErrorCodeEnum.PASSWORD_CHANGE_REQUIRED]（code = password_change_required）。
     * 调用点位于 bcrypt 命中之后、markAsUsed/发令牌之前——账密登录、跨租户候选发现、
     * FlowEngine 批量验密与 OIDC resource-owner 密码授权全部经由本类这两条验密路径，
     * OIDC 入口按其既有 ProblemException → invalid_grant(detail) 折算带出该 code。
     * 标记过期（D4）→ 视同不匹配（见 [oneTimePasswordExpired]）。
     */
    private fun oneTimePasswordPending(credential: CredentialEntity): Boolean {
        val marker = OneTimePasswordMarkerCodec.read(credential.secretMetadata) ?: return false
        if (marker.isExpired()) {
            return false
        }
        logger.info(
            "一次性密码待改密登录被拒: credentialId={}, membershipId={}",
            credential.id, credential.membershipId,
        )
        return true
    }

    /** D4：bcrypt 命中但标记已过期 → 登录按普通「用户名或密码错误」处理（视同不匹配）。 */
    private fun oneTimePasswordExpired(credential: CredentialEntity): Boolean {
        val marker = OneTimePasswordMarkerCodec.read(credential.secretMetadata) ?: return false
        return marker.isExpired()
    }

    /**
     * legacy 口令迁移（透传 VERIFIED 后）：按当前成本因子重 hash 落库——
     * 无凭证行 → 建行（identifier = username、password=null）后写入 hash；
     * 空密文行 → 原行写入 hash。明文与 hash 恒不入日志/异常（秘密卫生硬规则）。
     */
    private fun migrateLegacyPassword(membershipId: Long, rawPassword: String) {
        val membership = membershipRepository.findMembershipByIdUnscoped(membershipId)
        val tenantId = membership?.tenantId
        val username = membership?.username
        if (tenantId == null || username == null) {
            logger.warn("legacy 口令迁移跳过: membership 缺租户/用户名, membershipId={}", membershipId)
            return
        }

        val hash = PasswordUtils.genHashPassword(rawPassword, PASSWORD_HASH_COST)
        val existing = credentialStore.findByMembershipId(membershipId, CredentialEntity.TYPE_PASSWORD)
        if (existing == null) {
            val created = createPasswordCredentialForMembership(membershipId, tenantId, identifier = username, password = null)
            update(requireNotNull(created.internalId) { "新凭证缺少内部 id" }, hash)
        } else if (existing.secretHash.isNullOrBlank()) {
            update(requireNotNull(existing.id) { "存量凭证缺少内部 id" }, hash)
        }
        // 既有非空密文行（必为非启用行，否则走不到透传）不动：迁移只补空密文/建行

        // account-anomaly S3 同款漏斗事件；失败只告警不阻断登录
        runCatching {
            eventPublisher.publishEvent(
                AccountSecurityChangedEvent(
                    changeType = "LEGACY_PASSWORD_MIGRATED",
                    userId = membershipId,
                    username = username,
                    operatorId = null,
                    operatorUsername = "erp-sidecar",
                    detail = "legacy password migrated to bcrypt",
                    tenantId = tenantId
                )
            )
        }.onFailure {
            logger.warn("账号安全变更事件发布失败: membershipId={}, err={}", membershipId, it.message)
        }
    }

    /**
     * 登录验证成功后的透明升级：存量 hash 成本因子低于当前目标（如旧的 cost 10）
     * 时，用同一明文按 [PASSWORD_HASH_COST] 重 hash 落库。失败只告警不阻断登录。
     */
    private fun rehashIfNeeded(credential: CredentialEntity, rawPassword: String) {
        val hash = credential.secretHash ?: return
        val currentCost = hash.split("$").getOrNull(2)?.toIntOrNull() ?: return
        if (currentCost >= PASSWORD_HASH_COST) {
            return
        }
        runCatching {
            credential.secretHash = PasswordUtils.genHashPassword(rawPassword, PASSWORD_HASH_COST)
            credential.updatedAt = OffsetDateTime.now()
            credentialStore.update(credential)
            logger.info("密码 hash 透明升级: credentialId={}, cost {} → {}", credential.id, currentCost, PASSWORD_HASH_COST)
        }.onFailure {
            logger.warn("密码 hash 升级失败（不影响登录）: credentialId={}, {}", credential.id, it.message)
        }
    }
}
