package net.uiam.authn.service

/**
 * 登录防爆破追踪器接口（Redis 实现：失败计数 + 账号锁定）
 *
 * 抽象出接口供 protocol 层（OAuth2 password grant）复用同一套锁定语义，
 * 与 `/v1/login` 共享 Redis 锁键——任一端点的失败计数都会累计到同一把锁上。
 *
 * @author UIAM Team
 * @since 2026-09-02
 */
interface ILoginAttemptTracker {

    /**
     * 记录一次登录失败；达到阈值后锁定标识符
     *
     * @param identifier 用户标识（用户名/手机号）或 "ip:{ip}" 形式的 IP 维度键
     * @return 当前窗口内失败次数
     */
    fun loginFailed(identifier: String): Int

    /**
     * 记录登录成功：清空失败计数并解锁
     */
    fun loginSucceeded(identifier: String)

    /**
     * 标识符是否处于锁定期
     */
    fun isLocked(identifier: String): Boolean

    /** 剩余锁定时间（秒）；未锁定返回 0（072：锁定响应携带倒计时） */
    fun getRemainingLockTime(identifier: String): Long
}
