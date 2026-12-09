package net.uiam.authn.service.impl

import net.uiam.authn.domain.req.PasswordResetConfirmReq
import net.uiam.authn.domain.req.PasswordResetReq
import net.uiam.authn.domain.resp.PasswordResetResp
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.IPasswordResetService
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import org.slf4j.LoggerFactory
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import java.time.Duration


/**
 * 密码重置服务
 *
 * 使用单层 Membership 模型
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
@Service
class PasswordResetServiceImpl(
    private val tenantService: ITenantBaseService,
    private val spaceService: ISpaceService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val captchaService: ICaptchaService,
    private val spacePasswordPolicyService: ISpacePasswordPolicyService,
    private val redisTemplate: RedisTemplate<String, Any>
) : IPasswordResetService {
    private val logger = LoggerFactory.getLogger(PasswordResetServiceImpl::class.java)

    companion object {
        private const val VERIFICATION_CODE_KEY_PREFIX = "password:reset:code:"
        private const val VERIFICATION_CODE_EXPIRY_MINUTES = 15
        private const val VERIFICATION_CODE_LENGTH = 6
        private val VERIFICATION_CODE_CHARS = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
        private const val MAX_VERIFY_ATTEMPTS = 5
        private const val VERIFY_ATTEMPT_KEY_PREFIX = "password:reset:attempts:"
    }

    override fun requestReset(request: PasswordResetReq): PasswordResetResp {
        logger.info(
            "密码重置请求: tenantCode={}, account={}",
            request.tenantCode, maskAccount(request.account)
        )

        // 1. 验证租户
        val tenant = tenantService.getByCode(request.tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

        if (tenant.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用")
        }

        val tenantInternalId = tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

        // 2. 查找用户（通过邮箱或手机号，在 membership 中查找）
        val membership = findMembershipByEmailOrPhone(tenantInternalId, request.account)
        if (membership == null) {
            logger.warn("密码重置请求失败: 用户不存在 - account={}", maskAccount(request.account))
            return PasswordResetResp(success = true, message = "如果账号存在，验证码已发送")
        }

        // 3. 验证图形验证码（如果提供）
        val captchaKey = request.captchaKey
        val captcha = request.captcha
        if (!captchaKey.isNullOrEmpty() && !captcha.isNullOrEmpty()) {
            if (!captchaService.verifyCaptcha(captchaKey, captcha)) {
                throwError(ErrorCodeEnum.CAPTCHA_INVALID, "验证码不正确")
            }
        }

        // 4. 生成验证码
        val verificationCode = generateVerificationCode()
        val membershipId = membership.id!!.toString()
        val codeKey = verificationCodeKey(membershipId)

        redisTemplate.opsForValue().set(
            codeKey, verificationCode,
            Duration.ofMinutes(VERIFICATION_CODE_EXPIRY_MINUTES.toLong())
        )

        redisTemplate.delete(verifyAttemptKey(membershipId))

        // 5. 发送验证码（TODO: 实际发送邮件/短信）
        sendVerificationCode(membership, verificationCode)

        logger.info("密码重置验证码已生成: membershipId={}, expiryMinutes={}", membership.id, VERIFICATION_CODE_EXPIRY_MINUTES)

        return PasswordResetResp(success = true, message = "验证码已发送，有效期为 $VERIFICATION_CODE_EXPIRY_MINUTES 分钟")
    }

    override fun confirmReset(request: PasswordResetConfirmReq): PasswordResetResp {
        logger.info("密码重置确认请求: tenantCode={}, account={}", request.tenantCode, maskAccount(request.account))

        // 1. 验证租户
        val tenant = tenantService.getByCode(request.tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")
        val tenantInternalId = tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

        // 2. 查找用户
        val membership = findMembershipByEmailOrPhone(tenantInternalId, request.account)
            ?: throwError(ErrorCodeEnum.USER_NOT_FOUND, "用户不存在")

        val membershipId = membership.id!!.toString()

        // 3. 检查验证尝试次数
        val attemptKey = verifyAttemptKey(membershipId)
        val attempts = (redisTemplate.opsForValue().get(attemptKey) as? Long)?.toInt() ?: 0

        if (attempts >= MAX_VERIFY_ATTEMPTS) {
            throwError(ErrorCodeEnum.VERIFICATION_CODE_EXPIRED, "验证失败次数过多，请重新请求验证码")
        }

        // 4. 验证验证码
        val codeKey = verificationCodeKey(membershipId)
        val storedCode = redisTemplate.opsForValue().get(codeKey) as? String

        if (storedCode == null) {
            incrementVerifyAttempts(membershipId)
            throwError(ErrorCodeEnum.VERIFICATION_CODE_EXPIRED, "验证码已过期或不存在，请重新获取")
        }

        if (!storedCode.equals(request.verificationCode, ignoreCase = true)) {
            incrementVerifyAttempts(membershipId)
            throwError(ErrorCodeEnum.VERIFICATION_CODE_INVALID, "验证码不正确")
        }

        // 5. 验证密码一致性
        if (request.newPassword != request.confirmPassword) {
            throwError(ErrorCodeEnum.PASSWORD_MISMATCH, "两次输入的密码不一致")
        }

        // 6. 解析目标空间并验证密码策略：显式 spaceCode → "default" → "portal" → 租户首个活跃空间
        val space = resolveTenantSpaceWithFallback(spaceService, tenantInternalId, request.spaceCode)
        val spaceInternalId = space.internalId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "默认空间不存在")

        val passwordPolicy = spacePasswordPolicyService.getPolicy(spaceInternalId)
        val validationResult = passwordPolicy.validate(request.newPassword, membership.username ?: "")
        if (!validationResult.valid) {
            throwError(ErrorCodeEnum.PASSWORD_POLICY_VIOLATION, validationResult.errors.joinToString("; "))
        }

        // 7. 更新密码（使用 Credential Service，基于 membershipId）
        val credential = credentialBaseService.getByMembershipId(membership.id!!, "PASSWORD")
        if (credential != null) {
            val credentialId = credential.id
                ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "密码凭证UUID不存在")
            credentialBaseService.updatePassword(credentialId, request.newPassword)
        } else {
            credentialBaseService.createPasswordCredentialForMembership(
                membershipId = membership.id!!,
                tenantId = tenantInternalId,
                identifier = membership.username ?: "",
                password = request.newPassword
            )
        }

        // 8. 清除验证码和尝试次数
        redisTemplate.delete(codeKey)
        redisTemplate.delete(attemptKey)

        logger.info("密码重置成功: membershipId={}", membership.id)

        return PasswordResetResp(success = true, message = "密码重置成功，请使用新密码登录")
    }

    /**
     * 通过邮箱或手机号查找 membership
     */
    private fun findMembershipByEmailOrPhone(tenantId: Long, account: String): MembershipEntity? {
        // 尝试作为邮箱查找
        val byEmail = membershipInternalService.getByTenantAndEmail(tenantId, account)
        if (byEmail != null) return byEmail

        // 尝试作为手机号查找
        return membershipInternalService.getByTenantAndPhone(tenantId, account)
    }

    private fun generateVerificationCode(): String {
        return (1..VERIFICATION_CODE_LENGTH)
            .map { VERIFICATION_CODE_CHARS.random() }
            .joinToString("")
    }

    private fun sendVerificationCode(membership: MembershipEntity, code: String) {
        val destination = if (!membership.email.isNullOrBlank()) {
            logger.info("【模拟】发送邮件验证码: to={}, code={}", maskEmail(membership.email!!), code)
            membership.email
        } else if (!membership.phone.isNullOrBlank()) {
            logger.info("【模拟】发送短信验证码: to={}, code={}", maskPhone(membership.phone!!), code)
            membership.phone
        } else {
            logger.warn("用户没有邮箱或手机号，无法发送验证码: membershipId={}", membership.id)
            return
        }

        logger.info("验证码发送模拟: destination={}, code={}, expiryMinutes={}", destination, code, VERIFICATION_CODE_EXPIRY_MINUTES)
    }

    private fun incrementVerifyAttempts(userId: String) {
        val attemptKey = verifyAttemptKey(userId)
        val attempts = redisTemplate.opsForValue().increment(attemptKey) ?: 1L
        if (attempts == 1L) {
            redisTemplate.expire(attemptKey, Duration.ofMinutes(VERIFICATION_CODE_EXPIRY_MINUTES.toLong()))
        }
    }

    private fun verificationCodeKey(userId: String): String = "$VERIFICATION_CODE_KEY_PREFIX$userId"
    private fun verifyAttemptKey(userId: String): String = "$VERIFY_ATTEMPT_KEY_PREFIX$userId"

    private fun maskAccount(account: String): String {
        return when {
            account.contains("@") -> maskEmail(account)
            account.matches(Regex("^\\d{11}$")) -> maskPhone(account)
            else -> "***"
        }
    }

    private fun maskEmail(email: String): String {
        val parts = email.split("@")
        if (parts.size != 2) return "***"
        val (name, domain) = parts
        val maskedName = if (name.length > 3) name.substring(0, 3) + "***" else name
        return "$maskedName@$domain"
    }

    private fun maskPhone(phone: String): String {
        return when {
            phone.length >= 11 -> phone.substring(0, 3) + "****" + phone.substring(7)
            phone.length >= 7 -> phone.substring(0, 3) + "****"
            else -> "***"
        }
    }
}
