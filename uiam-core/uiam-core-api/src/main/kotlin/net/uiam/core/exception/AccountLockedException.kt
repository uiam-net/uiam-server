package net.uiam.core.exception

import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * 账户锁定异常
 *
 * 当用户因登录失败次数过多而被锁定时抛出
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
class AccountLockedException(
    /** 剩余锁定时间（秒） */
    val remainingLockTimeSeconds: Long,
    message: String = "账户已被锁定，请 ${remainingLockTimeSeconds / 60} 分钟后重试"
) : UiamException(
    errorCode = ErrorCodeEnum.ACCOUNT_LOCKED,
    message = message
)
