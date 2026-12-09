package net.uiam.authn.exception

import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.UiamException

/**
 * 密码验证异常
 *
 * 当密码不符合空间密码策略要求时抛出
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
class PasswordValidationException(
    /** 验证错误详情列表 */
    val errors: List<String>,
    message: String = errors.joinToString("; ")
) : UiamException(
    errorCode = ErrorCodeEnum.PASSWORD_POLICY_VIOLATION,
    message = message
)
