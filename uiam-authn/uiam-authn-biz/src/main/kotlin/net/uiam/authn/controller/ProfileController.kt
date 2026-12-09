package net.uiam.authn.controller

import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.rest.pagination.toPageAll
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.slf4j.LoggerFactory
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.*
import net.uiam.authn.domain.req.PasswordChangeReq
import net.uiam.authn.domain.req.ProfileUpdateReq
import net.uiam.authn.domain.req.mfa.MfaSmsActivateReq
import net.uiam.authn.domain.req.mfa.MfaSmsSendReq
import net.uiam.authn.domain.req.mfa.MfaTotpActivateReq
import net.uiam.authn.domain.resp.MfaFactorResp
import net.uiam.authn.domain.resp.ProfileResp
import net.uiam.authn.domain.resp.TotpSetupResp
import net.uiam.authn.config.SpacePasswordPolicy
import net.uiam.authn.repository.CredentialRepository
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IMfaService
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService

/**
 * 用户自助 Profile Controller
 *
 * 已认证用户管理自己的资料和密码
 *
 * @author UIAM Team
 */
@Tag(name = "👤 用户资料", description = "已认证用户管理自己的资料")
@RestController
@RequestMapping("/v1/user/profile")
class ProfileController(
    private val membershipRepository: MembershipRepository,
    private val credentialBaseService: ICredentialBaseService,
    private val credentialStore: CredentialRepository,
    private val tenantService: ITenantBaseService,
    private val spaceService: ISpaceService,
    private val mfaService: IMfaService,
    // 007：改密后全端踢出（旧密码已失效，存量 token 不应续命）；可空以兼容既有测试构造
    private val tokenRevocationService: net.uiam.authn.service.ITokenRevocationService? = null
) {
    private val logger = LoggerFactory.getLogger(javaClass)

    @GetMapping
    @Operation(summary = "获取个人资料", description = "获取当前登录用户的资料信息")
    fun getProfile(): ProfileResp {
        val userId = RequestContext.requireUserId()
        val membership = membershipRepository.findMembershipById(userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在")
        val tenantUuid = membership.tenantId?.let { tenantService.getById(it)?.id }
        val spaceUuid = membership.spaceId?.let { spaceService.getById(it)?.id }

        val hasPassword = credentialBaseService.getByMembershipId(userId, "PASSWORD") != null
        val mfaEnabled = hasActiveMfa(userId)

        return ProfileResp(
            id = membership.uuid,
            internalId = membership.id,
            tenantId = tenantUuid,
            internalTenantId = membership.tenantId,
            spaceId = spaceUuid,
            internalSpaceId = membership.spaceId,
            username = membership.username,
            displayName = membership.displayName,
            email = membership.email,
            phone = membership.phone,
            avatarUrl = membership.avatarUrl,
            memberType = membership.memberType,
            status = membership.status,
            hasPassword = hasPassword,
            mfaEnabled = mfaEnabled,
            createdAt = membership.createdAt?.toLocalDateTime()
        )
    }

    @PutMapping
    @Operation(summary = "更新个人资料", description = "修改展示类信息（昵称、头像）")
    fun updateProfile(@Valid @RequestBody req: ProfileUpdateReq): ProfileResp {
        val userId = RequestContext.requireUserId()
        val membership = membershipRepository.findMembershipById(userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在")

        req.displayName?.let { membership.displayName = it }
        req.avatarUrl?.let { membership.avatarUrl = it }

        membershipRepository.updateMembership(membership)
        logger.info("用户资料更新: userId={}, fields={}", userId, req)

        return getProfile()
    }

    @PutMapping("/password")
    @Operation(summary = "修改密码", description = "修改自己的密码，需验证原密码")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.PASSWORD_CHANGE,
        module = "个人中心",
        description = "用户修改密码",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = true,
        recordBody = false,
        sensitiveFields = ["oldPassword", "newPassword"]
    )
    fun changePassword(@Valid @RequestBody req: PasswordChangeReq) {
        val userId = RequestContext.requireUserId()

        // 验证原密码
        val verified = credentialBaseService.verifyPasswordForMembership(userId, req.oldPassword)
        if (!verified) {
            throwError(ErrorCodeEnum.INVALID_CREDENTIALS, "原密码错误")
        }

        // 使用空间密码策略验证新密码
        val policy = SpacePasswordPolicy.default()
        val membership = membershipRepository.findMembershipById(userId)
        val validationResult = policy.validate(req.newPassword, membership?.username ?: "")
        if (!validationResult.valid) {
            throwError(ErrorCodeEnum.PASSWORD_POLICY_VIOLATION, validationResult.errors.joinToString("; "))
        }

        // 获取密码凭证
        val credential = credentialBaseService.getByMembershipId(userId, "PASSWORD")
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "未找到密码凭证")

        val credentialId = credential.id
            ?: throwError(ErrorCodeEnum.CREDENTIAL_NOT_FOUND, "密码凭证UUID不存在")
        credentialBaseService.updatePassword(credentialId, req.newPassword)
        logger.info("用户密码修改成功: userId={}", userId)

        // 007：改密即全端踢出（含当前设备——旧密码签发的 token 全部作废，需重新登录）
        runCatching { tokenRevocationService?.revokeTokensOnPasswordChange(userId) }
            .onFailure { logger.warn("Post-password-change token revocation failed: {}", it.message) }
    }

    @GetMapping("/mfa")
    @Operation(summary = "MFA 状态", description = "获取当前用户的 MFA 启用状态")
    fun getMfaStatus(): Map<String, Any> {
        val userId = RequestContext.requireUserId()
        val enabled = hasActiveMfa(userId)
        return mapOf("mfa_enabled" to enabled)
    }

    @GetMapping("/mfa/factors")
    @Operation(summary = "MFA 因子清单", description = "列出当前用户已启用且已验证的 MFA 因子（uuid + 类型 + 绑定/最近使用时间）")
    fun listMfaFactors(): PageResult<MfaFactorResp> {
        val userId = RequestContext.requireUserId()
        return (mfaService.listFactors(userId)).toPageAll()
    }

    // ========== MFA Enrollment（设置-激活两步流） ==========

    @PostMapping("/mfa/totp/setup")
    @Operation(summary = "TOTP MFA 设置", description = "生成 secret 和二维码，待用户录入验证器后再调 activate")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_ENABLE,
        module = "个人中心",
        description = "用户设置 TOTP MFA",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["secret"]
    )
    fun setupTotp(): TotpSetupResp {
        val userId = RequestContext.requireUserId()
        val membership = membershipRepository.findMembershipById(userId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "用户不存在")
        val account = membership.username ?: "user-$userId"
        return mfaService.setupTotp(userId, issuer = "UIAM", account = account)
    }

    @PostMapping("/mfa/totp/activate")
    @Operation(summary = "TOTP MFA 激活", description = "用验证器生成的 6 位 code 完成 TOTP 绑定")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_ENABLE,
        module = "个人中心",
        description = "用户激活 TOTP MFA",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["code"]
    )
    fun activateTotp(@Valid @RequestBody req: MfaTotpActivateReq): Map<String, Any> {
        val userId = RequestContext.requireUserId()
        mfaService.activateTotp(userId, req.credentialId, req.code)
        return mapOf("activated" to true)
    }

    @PostMapping("/mfa/sms/send")
    @Operation(summary = "SMS MFA 发送验证码", description = "向指定手机号发送短信验证码")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_ENABLE,
        module = "个人中心",
        description = "用户发送 SMS MFA 验证码",
        riskLevel = RiskLevelEnum.LOW,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["phone"]
    )
    fun sendSmsCodeForMfa(@Valid @RequestBody req: MfaSmsSendReq): Map<String, Any?> {
        val userId = RequestContext.requireUserId()
        val resp = mfaService.sendSmsCode(userId, req.phone)
        return mapOf(
            "success" to resp.success,
            "expiresIn" to resp.expiresIn,
            "errorMessage" to resp.errorMessage
        )
    }

    @PostMapping("/mfa/sms/activate")
    @Operation(summary = "SMS MFA 激活", description = "用收到的短信验证码完成 SMS MFA 绑定")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_ENABLE,
        module = "个人中心",
        description = "用户激活 SMS MFA",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["code", "phone"]
    )
    fun activateSms(@Valid @RequestBody req: MfaSmsActivateReq): Map<String, Any> {
        val userId = RequestContext.requireUserId()
        mfaService.activateSms(userId, req.phone, req.code)
        return mapOf("activated" to true)
    }

    @PostMapping("/mfa/backup-codes/generate")
    @Operation(summary = "生成备份恢复码", description = "全量替换；明文仅本次返回（库中只存哈希）；启用 MFA 后调用")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_ENABLE,
        module = "个人中心",
        description = "用户生成备份恢复码",
        riskLevel = RiskLevelEnum.HIGH,
        recordParams = false,
        recordBody = false,
        sensitiveFields = ["codes"]
    )
    fun generateBackupCodes(): Map<String, Any> {
        val userId = RequestContext.requireUserId()
        val codes = mfaService.generateBackupCodes(userId)
        return mapOf("codes" to codes, "remaining" to codes.size)
    }

    @GetMapping("/mfa/backup-codes/count")
    @Operation(summary = "剩余备份码数量", description = "查询剩余未使用的备份恢复码数量")
    fun countBackupCodes(): Map<String, Any> {
        val userId = RequestContext.requireUserId()
        return mapOf("remaining" to mfaService.countBackupCodes(userId))
    }

    @ResponseStatus(HttpStatus.NO_CONTENT)
    @DeleteMapping("/mfa/{factorId}")
    @Operation(summary = "删除 MFA factor", description = "删除指定的 MFA 凭证（软删除）")
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.MFA_DISABLE,
        module = "个人中心",
        description = "用户删除 MFA factor",
        riskLevel = RiskLevelEnum.MEDIUM,
        recordParams = true,
        recordBody = false
    )
    fun removeMfaFactor(@PathVariable factorId: String) {
        val userId = RequestContext.requireUserId()
        val removed = mfaService.removeFactor(userId, factorId)
        if (!removed) {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "MFA factor 不存在: $factorId")
        }
    }

    /**
     * 检查用户是否有活跃的 MFA 凭证
     */
    private fun hasActiveMfa(userId: Long): Boolean {
        val count = credentialStore.countActiveMfaByMembershipId(userId)
        return count > 0
    }
}
