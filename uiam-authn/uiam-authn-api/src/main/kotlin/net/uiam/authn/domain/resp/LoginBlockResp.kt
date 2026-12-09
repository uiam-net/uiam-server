package net.uiam.authn.domain.resp

/**
 * 登录阻止结果
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
data class LoginBlockResp(
    /** 是否被阻止 */
    val blocked: Boolean,

    /** 阻止原因 */
    val reason: String? = null,

    /** 失败次数 */
    val failureCount: Int = 0,

    /** 剩余锁定时间（分钟） */
    val remainingMinutes: Int = 0
) {
    companion object {
        /**
         * 创建未阻止的结果
         */
        fun notBlocked(): LoginBlockResp {
            return LoginBlockResp(blocked = false)
        }

        /**
         * 创建已阻止的结果
         */
        fun blocked(reason: String, failureCount: Int, remainingMinutes: Int): LoginBlockResp {
            return LoginBlockResp(
                blocked = true,
                reason = reason,
                failureCount = failureCount,
                remainingMinutes = remainingMinutes
            )
        }
    }
}
