package net.uiam.authn.service.impl

import net.uiam.authn.domain.req.InvitationRegisterRequest
import net.uiam.authn.domain.req.UserRegisterReq
import net.uiam.authn.domain.resp.RegisterResp
import net.uiam.authn.service.ICaptchaService
import net.uiam.authn.service.ICredentialBaseService
import net.uiam.authn.service.IRegisterService
import net.uiam.authn.service.ISpacePasswordPolicyService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.enums.TenantQuotaTypeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.attribute.IMembershipAttributeValuesService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceFeatureService
import net.uiam.core.service.space.ISpaceInvitationService
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.system.ITenantQuotaService
import net.uiam.core.service.user.ISpaceService
import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional

/**
 * 用户注册服务
 *
 * 使用单层 Membership 模型
 *
 * @author UIAM Team
 * @since 2025-02-07
 */
@Service
class RegisterServiceImpl(
    private val tenantService: ITenantBaseService,
    private val spaceService: ISpaceService,
    private val membershipBaseService: IMembershipBaseService,
    private val membershipInternalService: IMembershipInternalService,
    private val credentialBaseService: ICredentialBaseService,
    private val captchaService: ICaptchaService,
    private val spacePasswordPolicyService: ISpacePasswordPolicyService,
    private val tenantQuotaService: ITenantQuotaService,
    private val spaceFeatureService: ISpaceFeatureService,
    private val spaceInvitationService: ISpaceInvitationService,
    private val membershipFieldValuesService: IMembershipAttributeValuesService
) : IRegisterService {
    private val logger = LoggerFactory.getLogger(RegisterServiceImpl::class.java)

    override fun register(request: UserRegisterReq): RegisterResp {
        logger.info(
            "用户注册请求: tenantCode={}, username={}",
            request.tenantCode, request.username
        )

        // 1. 验证租户
        val tenant = tenantService.getByCode(request.tenantCode)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

        if (tenant.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用，无法注册")
        }

        val tenantInternalId = tenant.internalId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "租户不存在")

        // 2. 验证验证码
        val captchaKey = request.captchaKey
        val captcha = request.captcha
        if (captchaKey != null && captcha != null) {
            if (!captchaService.verifyCaptcha(captchaKey, captcha)) {
                throwError(ErrorCodeEnum.CAPTCHA_INVALID, "验证码不正确")
            }
        }

        // 3. 验证密码一致性
        if (request.password != request.confirmPassword) {
            throwError(ErrorCodeEnum.PASSWORD_MISMATCH, "两次输入的密码不一致")
        }

        // 4. 检查租户用户配额
        tenantQuotaService.checkQuotaOrThrow(tenantInternalId, TenantQuotaTypeEnum.USER)

        // 5. 检查用户名是否已存在
        val existingMembership = membershipBaseService.getByTenantAndUsername(
            tenantId = tenantInternalId,
            username = request.username
        )
        if (existingMembership != null) {
            throwError(ErrorCodeEnum.USER_ALREADY_EXISTS, "用户名已被使用")
        }

        // 6. 解析目标空间：显式 spaceCode → "default" → "portal" → 租户首个活跃空间
        val space = resolveTenantSpaceWithFallback(spaceService, tenantInternalId, request.spaceCode)
        val spaceInternalId = space.internalId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "默认空间不存在，请联系管理员")

        // 7. 检查空间是否允许自注册
        spaceFeatureService.assertFeatureEnabled(spaceInternalId, Feature.SELF_REGISTRATION)

        // 8. 根据空间模式派生成员类型（EIAM 模式为 staff，CIAM 模式为 member）
        val memberType = if (space.mode.equals("eiam", ignoreCase = true)) "staff" else "member"

        // 9. 验证密码策略
        val passwordPolicy = spacePasswordPolicyService.getPolicy(spaceInternalId)
        val validationResult = passwordPolicy.validate(request.password, request.username)
        if (!validationResult.valid) {
            throwError(
                ErrorCodeEnum.PASSWORD_POLICY_VIOLATION,
                validationResult.errors.joinToString("; ")
            )
        }

        // 10. 创建成员关系（Membership，直接包含用户信息）
        val membership = membershipInternalService.createWithProfile(
            tenantId = tenantInternalId,
            spaceId = spaceInternalId,
            username = request.username,
            email = request.email,
            displayName = request.nickname ?: request.username,
            memberType = memberType
        )

        // 11. 创建密码凭证（基于 membershipId）
        credentialBaseService.createPasswordCredentialForMembership(
            membershipId = membership.id!!,
            tenantId = tenantInternalId,
            identifier = request.username,
            password = request.password
        )

        // 12. 写入扩展属性值（公开流程：roleIds 空集 = 继承默认可见+可编辑，仅做类型/选项校验；
        //     不强制 required；失败不阻断注册）
        try {
            membershipFieldValuesService.replaceFieldValues(
                tenantId = tenantInternalId,
                spaceId = spaceInternalId,
                membershipId = membership.id!!,
                values = request.customFields ?: emptyMap(),
                roleIds = emptyList()
            )
        } catch (e: Exception) {
            logger.warn("注册扩展属性值写入失败（不阻断注册）: membershipId={}, error={}", membership.id, e.message)
        }

        logger.info(
            "用户注册成功: membershipId={}, username={}, tenantId={}",
            membership.id, membership.username, tenant.id
        )

        return RegisterResp(
            userId = membership.uuid ?: throw IllegalStateException("Membership UUID 为空: ${membership.id ?: "unknown"}"),
            username = membership.username ?: "",
            message = "注册成功"
        )
    }

    @Transactional
    override fun registerWithInvitation(code: String, request: InvitationRegisterRequest): RegisterResp {
        logger.info("邀请码注册请求: code={}, username={}", code, request.username)

        // 1. 验证邀请码并获取邀请信息
        val invitation = spaceInvitationService.getByCode(code)

        // 2. 使用邀请码（递增已用次数）
        spaceInvitationService.useInvitation(code, request.email)

        // 3. 获取租户和空间信息
        val tenantId = invitation.internalTenantId
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "邀请关联的租户不存在")
        val spaceId = invitation.internalSpaceId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "邀请关联的空间不存在")

        val tenant = tenantService.getById(tenantId)
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "邀请关联的租户不存在")
        if (tenant.status != 1) {
            throwError(ErrorCodeEnum.TENANT_DISABLED, "租户已被禁用，无法注册")
        }

        val space = spaceService.getById(spaceId)
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "邀请关联的空间不存在")

        // 4. 验证密码一致性
        if (request.password != request.confirmPassword) {
            throwError(ErrorCodeEnum.PASSWORD_MISMATCH, "两次输入的密码不一致")
        }

        // 5. 检查租户用户配额
        tenantQuotaService.checkQuotaOrThrow(tenantId, TenantQuotaTypeEnum.USER)

        // 6. 检查用户名是否已存在
        val existingMembership = membershipBaseService.getByTenantAndUsername(
            tenantId = tenantId,
            username = request.username
        )
        if (existingMembership != null) {
            throwError(ErrorCodeEnum.USER_ALREADY_EXISTS, "用户名已被使用")
        }

        // 7. 验证密码策略
        val passwordPolicy = spacePasswordPolicyService.getPolicy(spaceId)
        val validationResult = passwordPolicy.validate(request.password, request.username)
        if (!validationResult.valid) {
            throwError(
                ErrorCodeEnum.PASSWORD_POLICY_VIOLATION,
                validationResult.errors.joinToString("; ")
            )
        }

        // 8. 创建成员关系（使用邀请中指定的 memberType）
        val membership = membershipInternalService.createWithProfile(
            tenantId = tenantId,
            spaceId = spaceId,
            username = request.username,
            email = request.email,
            displayName = request.nickname ?: request.username,
            memberType = invitation.memberType
        )

        // 9. 创建密码凭证
        credentialBaseService.createPasswordCredentialForMembership(
            membershipId = membership.id!!,
            tenantId = tenantId,
            identifier = request.username,
            password = request.password
        )

        logger.info(
            "邀请码注册成功: membershipId={}, username={}, tenantId={}, spaceId={}, memberType={}",
            membership.id, membership.username, tenantId, spaceId, invitation.memberType
        )

        return RegisterResp(
            userId = membership.uuid ?: throw IllegalStateException("Membership UUID 为空: ${membership.id ?: "unknown"}"),
            username = membership.username ?: "",
            message = "邀请注册成功"
        )
    }
}
