package net.uiam.authn.service.impl

import net.uiam.authn.config.MfaProperties
import net.uiam.authn.domain.entity.MfaCredentialEntity
import net.uiam.authn.domain.enums.MfaTypeEnum
import net.uiam.authn.domain.event.AccountSecurityChangedEvent
import net.uiam.authn.domain.resp.MfaFactorResp
import net.uiam.authn.domain.resp.MfaVerifyResp
import net.uiam.authn.domain.resp.SendCodeResp
import net.uiam.authn.domain.resp.TotpSetupResp
import net.uiam.authn.repository.SecurityRepository
import net.uiam.authn.service.IMfaService
import net.uiam.authn.util.TotpUtil
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.TenantRepository
import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import java.net.URLEncoder
import java.nio.charset.StandardCharsets
import java.time.OffsetDateTime
import java.security.SecureRandom
import java.util.*

/**
 * MFA服务实现
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
@Service
class MfaServiceImpl(
    private val securityStore: SecurityRepository,
    private val mfaProperties: MfaProperties,
    private val membershipRepository: MembershipRepository? = null,
    private val tenantRepository: TenantRepository? = null,
    private val secretEncryptionService: net.uiam.core.service.security.SecretEncryptionService? = null,
    private val eventPublisher: ApplicationEventPublisher? = null
) : IMfaService {

    /** 080：secret 列密文化后，存量明文原样返回（decryptIfEncrypted 语义） */
    private fun decryptSecret(value: String?): String? =
        secretEncryptionService?.decryptIfEncrypted(value) ?: value

    /** 账号安全变更事件发布（account-anomaly S3，runCatching 绝不影响主流程） */
    private fun publishAccountSecurityChanged(
        changeType: String,
        userId: Long,
        detail: String?
    ) {
        runCatching {
            eventPublisher?.publishEvent(
                AccountSecurityChangedEvent(
                    changeType = changeType,
                    userId = userId,
                    username = null,
                    operatorId = RequestContext.getUserId(),
                    operatorUsername = RequestContext.getUsername().ifBlank { null },
                    detail = detail,
                    tenantId = RequestContext.getTenantId()
                )
            )
        }.onFailure {
            logger.warn("账号安全变更事件发布失败: changeType={}, userId={}, err={}", changeType, userId, it.message)
        }
    }

    private fun encryptSecret(value: String): String =
        secretEncryptionService?.encrypt(value) ?: value

    private val logger = LoggerFactory.getLogger(MfaServiceImpl::class.java)

    // ========== TOTP相关 ==========

    override fun generateTotpSecret(userId: Long, issuer: String): String {
        // 使用 RFC 6238 标准的 Base32 密钥（兼容 Google Authenticator 等验证器）
        val secret = TotpUtil.generateSecret(mfaProperties.totpSecretSize)
        logger.debug("生成TOTP密钥: userId={}, secret={}", userId, "*****")
        return secret
    }

    override fun verifyTotpCode(userId: Long, code: String): Boolean {
        val credential = securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.TOTP.code)
            ?: run {
                logger.warn("TOTP凭证不存在或未启用: userId={}", userId)
                return false
            }

        val secret = decryptSecret(credential.secret) ?: run {
            logger.warn("TOTP密钥为空: userId={}, credentialId={}", userId, credential.id)
            return false
        }

        // 073 防重放：同一 code 在其时间窗内已通过过一次 → 直接拒绝（此处只读标记，
        // 写入标记在 verifyMfaCode 成功路径——避免 setup/activate 流误标记）
        if (isTotpCodeUsed(userId, code)) {
            logger.warn("TOTP code replay detected: userId={}", userId)
            return false
        }

        // RFC 6238 标准验证，允许前后 1 个时间窗口（共 90 秒容错）
        val isValid = TotpUtil.verifyCode(
            secret = secret,
            code = code,
            timeStepSeconds = mfaProperties.totpTimeStepSeconds,
            allowedWindow = mfaProperties.totpTimeSteps,
            algorithm = mfaProperties.totpAlgorithm,
        )

        if (isValid) {
            val mfaIdentifier = credential.uuid ?: credential.id?.toString()
            if (mfaIdentifier != null) {
                updateLastUsedTime(userId, mfaIdentifier)
            }
            logger.debug("TOTP验证成功: userId={}", userId)
        } else {
            logger.warn("TOTP验证失败: userId={}", userId)
        }

        return isValid
    }

    override fun generateTotpQrCodeUrl(
        userId: Long,
        secret: String,
        issuer: String,
        account: String
    ): String {
        // 格式：otpauth://totp/label?secret=secret&issuer=issuer
        // label通常是 account@issuer
        val encodedIssuer = URLEncoder.encode(issuer, StandardCharsets.UTF_8)
        val encodedAccount = URLEncoder.encode("$account@$encodedIssuer", StandardCharsets.UTF_8)

        return "otpauth://totp/$encodedAccount?secret=$secret&issuer=$encodedIssuer"
    }

    // ========== SMS/Email验证码相关 ==========

    override fun sendSmsCode(userId: Long, phoneNumber: String): SendCodeResp {
        // 检查发送频率限制
        if (!checkRateLimit(userId)) {
            return SendCodeResp.failure("验证码发送过于频繁，请稍后再试")
        }

        // 生成6位验证码
        val code = generateVerificationCode()

        // TODO: 实际发送SMS需要第三方服务（如阿里云、腾讯云）
        // 这里记录日志作为示例
        logger.info(
            "发送SMS验证码: userId={}, phone={}, code={}",
            userId, maskPhoneNumber(phoneNumber), code
        )

        // 保存验证码到MFA凭证表（临时存储）
        saveTemporaryCode(userId, MfaTypeEnum.SMS, phoneNumber, code)

        return SendCodeResp.success()
    }

    override fun sendEmailCode(userId: Long, email: String): SendCodeResp {
        // 检查发送频率限制
        if (!checkRateLimit(userId)) {
            return SendCodeResp.failure("验证码发送过于频繁，请稍后再试")
        }

        // 生成6位验证码
        val code = generateVerificationCode()

        // TODO: 实际发送Email需要邮件服务（如SMTP、SendGrid）
        // 这里记录日志作为示例
        logger.info(
            "发送Email验证码: userId={}, email={}, code={}",
            userId, maskEmail(email), code
        )

        // 保存验证码到MFA凭证表（临时存储）
        saveTemporaryCode(userId, MfaTypeEnum.EMAIL, email, code)

        return SendCodeResp.success()
    }

    override fun verifyCode(userId: Long, code: String, type: MfaTypeEnum): Boolean {
        // 查找最新的验证码记录
        val credential = securityStore.findLatestMfaByUserIdAndType(userId, type.code)
            ?: return false

        // 验证码是否过期
        val expirationTime = credential.createdAt?.plusSeconds(mfaProperties.codeExpirationSeconds.toLong())
            ?: return false

        if (OffsetDateTime.now().isAfter(expirationTime)) {
            logger.warn("验证码已过期: userId={}, type={}", userId, type)
            return false
        }

        // 验证码是否匹配
        // TODO: 实际应用中应该使用加密存储的验证码
        val isValid = (decryptSecret(credential.secret) == code)

        if (isValid) {
            // 标记为已验证并更新最后使用时间
            credential.isVerified = true
            credential.verifiedAt = OffsetDateTime.now()
            credential.lastUsedAt = OffsetDateTime.now()
            securityStore.updateMfa(credential)

            logger.debug("验证码验证成功: userId={}, type={}", userId, type)
        } else {
            logger.warn("验证码验证失败: userId={}, type={}", userId, type)
        }

        return isValid
    }

    // ========== MFA凭证管理 ==========

    override fun disableMfa(userId: Long, mfaId: String?) {
        if (mfaId != null) {
            val credential = findCredentialEntity(mfaId)
                ?: return
            // 禁用指定的MFA凭证
            credential.isEnabled = false
            credential.updatedAt = OffsetDateTime.now()
            securityStore.updateMfa(credential)
            logger.info("禁用MFA: userId={}, mfaId={}", userId, mfaId)
            publishAccountSecurityChanged("MFA_FACTOR_REMOVED", userId, detail = credential.type ?: mfaId)
        } else {
            // 禁用用户的所有MFA凭证
            securityStore.disableAllMfaByUserId(userId)
            logger.info("禁用用户所有MFA: userId={}", userId)
            publishAccountSecurityChanged("MFA_FACTOR_REMOVED", userId, detail = "all")
        }
    }

    override fun listFactors(userId: Long): List<MfaFactorResp> {
        // 与 getUserMfaCredentials 同一存储读路径；仅暴露已启用且已验证的 factor
        // （待激活 setup 行 / 临时验证码 isVerified=false，被 isActive() 过滤）
        return securityStore.listAllMfaByUserId(userId)
            .filter { it.isActive() }
            .map { entity ->
                MfaFactorResp(
                    credentialId = entity.uuid ?: entity.id?.toString() ?: "",
                    type = entity.type ?: entity.getMfaType()?.code ?: "",
                    createdAt = entity.createdAt,
                    lastUsedAt = entity.lastUsedAt
                )
            }
    }

    override fun isMfaEnabled(userId: Long): Boolean {
        val count = securityStore.countEnabledVerifiedMfa(userId)
        return count > 0
    }

    override fun verifyMfaCode(userId: Long, code: String): MfaVerifyResp {
        // 0. 备份恢复码优先（073）：一次性——用后即作废；格式独立（短横线分组）避免与
        //    6 位动态码混淆。命中即成功，不需要再试其它通道
        if (verifyBackupCode(userId, code)) {
            return MfaVerifyResp.success(MfaTypeEnum.BACKUP_CODE)
        }

        // 1. TOTP（防重放：同一 code 在其时间窗内只允许通过一次，073）
        if (verifyTotpCode(userId, code)) {
            markTotpCodeUsed(userId, code)
            return MfaVerifyResp.success(MfaTypeEnum.TOTP)
        }

        // 2. SMS / Email 临时验证码（5 分钟窗内的一次性码）
        if (verifyCode(userId, code, MfaTypeEnum.SMS)) {
            return MfaVerifyResp.success(MfaTypeEnum.SMS)
        }
        if (verifyCode(userId, code, MfaTypeEnum.EMAIL)) {
            return MfaVerifyResp.success(MfaTypeEnum.EMAIL)
        }

        // 验证失败——不回显 code 本体（凭证材料不进日志）
        logger.warn("MFA验证失败: userId={}", userId)
        return MfaVerifyResp.failure("验证码错误")
    }

    override fun updateLastUsedTime(userId: Long, mfaId: String) {
        val credential = findCredentialEntity(mfaId) ?: return
        credential.lastUsedAt = OffsetDateTime.now()
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)
    }

    // ========== MFA Enrollment（设置-激活两步流） ==========

    override fun setupTotp(userId: Long, issuer: String, account: String): TotpSetupResp {
        val secret = generateTotpSecret(userId, issuer)
        val qrCodeUrl = generateTotpQrCodeUrl(userId, secret, issuer, account)

        // 落库一条 pending TOTP 凭证（isEnabled=true 但 isVerified=false）
        val entity = MfaCredentialEntity.createTotp(
            userId = userId,
            // 落库密文；明文仅当次响应返回（TotpSetupResp）供验证器扫码
            secret = encryptSecret(secret),
            name = account
        ).apply {
            tenantId = RequestContext.getTenantId()
            createdAt = OffsetDateTime.now()
            updatedAt = OffsetDateTime.now()
        }
        securityStore.insertMfa(entity)

        logger.info("TOTP setup 完成，等待激活: userId={}, credentialId={}", userId, entity.uuid)

        return TotpSetupResp(
            credentialId = entity.uuid ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "TOTP 凭证 UUID 生成失败"),
            secret = secret,
            qrCodeUrl = qrCodeUrl,
            issuer = issuer,
            account = account
        )
    }

    override fun activateTotp(userId: Long, credentialId: String, code: String): Boolean {
        val credential = findCredentialEntity(credentialId)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "MFA 凭证不存在: $credentialId")

        // 校验归属
        throwError(credential.userId != userId, ErrorCodeEnum.VALIDATION_ERROR, "凭证不属于当前用户")
        // 校验类型
        throwError(!credential.isTotp(), ErrorCodeEnum.VALIDATION_ERROR, "凭证类型不是 TOTP")
        // 已激活直接返回
        if (credential.isVerified) {
            return true
        }
        // 校验 secret 存在
        val secret = decryptSecret(credential.secret)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "凭证密钥缺失")

        // 用 TotpUtil 校验 code（不走 verifyTotpCode，因为那条路径要求凭证已 verified）
        val isValid = TotpUtil.verifyCode(
            secret = secret,
            code = code,
            timeStepSeconds = mfaProperties.totpTimeStepSeconds,
            allowedWindow = mfaProperties.totpTimeSteps,
            algorithm = mfaProperties.totpAlgorithm,
        )
        throwError(!isValid, ErrorCodeEnum.MFA_CODE_INVALID, "TOTP 验证码错误")

        credential.isVerified = true
        credential.verifiedAt = OffsetDateTime.now()
        credential.lastUsedAt = OffsetDateTime.now()
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)

        logger.info("TOTP 激活成功: userId={}, credentialId={}", userId, credentialId)
        return true
    }

    override fun activateSms(userId: Long, phoneNumber: String, code: String): Boolean {
        // 1. 校验临时验证码（verifyCode 内部已处理过期 + 标记 verified）
        val valid = verifyCode(userId, code, MfaTypeEnum.SMS)
        throwError(!valid, ErrorCodeEnum.MFA_CODE_INVALID, "短信验证码错误或已过期")

        // 2. 找到刚才 verify 过的临时 SMS 凭证（verifyCode 已把它标 isVerified=true）
        val credential = securityStore.findMfaByUserIdAndType(userId, MfaTypeEnum.SMS.code)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "未找到 SMS 凭证记录")

        // 3. 升级为正式 factor：把 secret 从临时 code 改成手机号
        //    这样不需要新 repository 方法（删除+插入），直接 update 现有记录
        credential.secret = phoneNumber
        credential.name = "SMS"
        credential.isVerified = true
        credential.verifiedAt = OffsetDateTime.now()
        credential.lastUsedAt = OffsetDateTime.now()
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)

        logger.info("SMS MFA 激活成功: userId={}, phone={}", userId, maskPhoneNumber(phoneNumber))
        return true
    }

    override fun removeFactor(userId: Long, factorId: String): Boolean {
        val credential = findCredentialEntity(factorId) ?: return false
        if (credential.userId != userId) {
            return false
        }
        credential.isEnabled = false
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)
        logger.info("删除 MFA factor: userId={}, factorId={}", userId, factorId)
        publishAccountSecurityChanged("MFA_FACTOR_REMOVED", userId, detail = credential.type ?: factorId)
        return true
    }

    // ========== 备份恢复码（073） ==========

    override fun generateBackupCodes(userId: Long): List<String> {
        val count = mfaProperties.backupCodesCount
        val length = mfaProperties.backupCodesLength
        val codes = (1..count).map { generateBackupCode(length) }

        val credential = securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.TOTP.code)
            ?: securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.SMS.code)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "尚未启用任何 MFA 因子，无法生成备份码")

        // 只存哈希（SHA-256，固定盐因子 userId）——备份码等价密码材料，泄露即绕过 MFA
        credential.backupCodes = codes.joinToString(",") { hashBackupCode(userId, it) }
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)

        logger.info("Generated {} backup codes for user {}", count, userId)
        // 明文仅此一次返回（与 022 client_secret 一次性语义一致）
        return codes
    }

    override fun verifyBackupCode(userId: Long, code: String): Boolean {
        if (!code.contains("-")) {
            return false // 备份码固定短横线分组格式，6 位纯数字动态码直接走 TOTP 通道
        }
        val credential = securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.TOTP.code)
            ?: securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.SMS.code)
            ?: return false

        val stored = credential.backupCodes?.split(",")?.filter { it.isNotBlank() } ?: return false
        val candidate = hashBackupCode(userId, code)

        if (stored.none { it == candidate }) {
            return false
        }

        // 一次性：用后移除（剩余数量由 countBackupCodes 查询面回显）
        val remaining = stored.filter { it != candidate }
        credential.backupCodes = remaining.joinToString(",")
        credential.lastUsedAt = OffsetDateTime.now()
        credential.updatedAt = OffsetDateTime.now()
        securityStore.updateMfa(credential)
        logger.info("Backup code consumed for user {}, remaining={}", userId, remaining.size)
        return true
    }

    override fun countBackupCodes(userId: Long): Int {
        val credential = securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.TOTP.code)
            ?: securityStore.findMfaByUserIdAndTypeEnabledVerified(userId, MfaTypeEnum.SMS.code)
        return credential?.backupCodes?.split(",")?.count { it.isNotBlank() } ?: 0
    }

    /** 备份码哈希：SHA-256(userId + ":" + normalized)，格式独立于 TOTP/SMS 通道 */
    private fun hashBackupCode(userId: Long, code: String): String {
        val normalized = code.replace("-", "").uppercase()
        val digest = java.security.MessageDigest.getInstance("SHA-256")
            .digest("$userId:$normalized".toByteArray(Charsets.UTF_8))
        return java.util.Base64.getEncoder().encodeToString(digest)
    }

    /** 备份码明文：XXXX-XXXX（短横线分组；长度取配置 backupCodesLength 折半分组） */
    private fun generateBackupCode(length: Int): String {
        val alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789" // 去易混淆字符（0/O/1/I）
        val random = SecureRandom()
        val body = (1..length).map { alphabet[random.nextInt(alphabet.length)] }.joinToString("")
        val half = length / 2
        return body.substring(0, half) + "-" + body.substring(half)
    }

    // ========== TOTP 防重放（073） ==========

    /** 进程内已用 code 窗口（userId → code → 过期时刻）；生产 Redis 版可平替，接口不变 */
    private val usedTotpCodes = java.util.concurrent.ConcurrentHashMap<String, java.time.Instant>()

    /** 同一 code 在其时间窗内只允许通过一次；重放 → 视为验证失败 */
    private fun markTotpCodeUsed(userId: Long, code: String) {
        val window = java.time.Duration.ofSeconds(
            mfaProperties.totpTimeStepSeconds.toLong() * mfaProperties.totpTimeSteps.coerceAtLeast(1)
        )
        usedTotpCodes["${userId}:${code}"] = java.time.Instant.now().plus(window)
        // 顺手清理过期项（窗口短，条目量极小）
        val now = java.time.Instant.now()
        usedTotpCodes.entries.removeIf { it.value.isBefore(now) }
    }

    private fun isTotpCodeUsed(userId: Long, code: String): Boolean =
        usedTotpCodes["${userId}:${code}"]?.isAfter(java.time.Instant.now()) == true

    // ========== 私有辅助方法 ==========

    /**
     * 生成验证码
     */
    private fun generateVerificationCode(): String {
        // 073：SecureRandom（此前 java.util.Random 可预测——验证码可被推测）
        val random = SecureRandom()
        val code = StringBuilder()

        repeat(mfaProperties.codeLength) {
            code.append(random.nextInt(10))
        }

        return code.toString()
    }

    /**
     * 检查发送频率限制
     */
    private fun checkRateLimit(userId: Long): Boolean {
        val oneMinuteAgo = OffsetDateTime.now().minusSeconds(mfaProperties.codeRateLimitSeconds.toLong())
        val count = securityStore.countMfaRateLimit(
            userId,
            listOf(MfaTypeEnum.SMS.code, MfaTypeEnum.EMAIL.code),
            oneMinuteAgo
        )
        return count == 0L
    }

    /**
     * 保存临时验证码（用于SMS/Email验证）
     */
    private fun saveTemporaryCode(
        userId: Long,
        type: MfaTypeEnum,
        target: String,
        code: String
    ) {
        val credential = MfaCredentialEntity(
            userId = userId,
            type = type.code,
            // 验证码密文落库（080）；verifyCode 读取侧 decryptIfEncrypted 兼容存量明文
            secret = encryptSecret(code),
            isEnabled = true,
            isVerified = false
        )

        securityStore.insertMfa(credential)
    }

    /**
     * 掩码手机号（用于日志）
     */
    private fun maskPhoneNumber(phone: String): String {
        return if (phone.length >= 7) {
            phone.substring(0, 3) + "****" + phone.substring(7)
        } else {
            "****"
        }
    }

    /**
     * 掩码邮箱（用于日志）
     */
    private fun maskEmail(email: String): String {
        val atIndex = email.indexOf('@')
        return if (atIndex > 0) {
            val prefix = email.substring(0, Math.min(3, atIndex))
            val domain = email.substring(atIndex)
            "$prefix****$domain"
        } else {
            "****"
        }
    }

    private fun findCredentialEntity(identifier: String): MfaCredentialEntity? {
        val internalId = identifier.toLongOrNull()
        if (internalId != null) {
            return securityStore.findMfaById(internalId)
        }

        return securityStore.findMfaByUuid(identifier)
    }
}
