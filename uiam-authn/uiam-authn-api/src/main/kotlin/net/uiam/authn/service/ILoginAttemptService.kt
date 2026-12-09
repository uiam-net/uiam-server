package net.uiam.authn.service

import net.uiam.authn.domain.req.login.RecordLoginAttemptReq
import net.uiam.authn.domain.resp.LoginAttemptSummary
import net.uiam.authn.domain.resp.LoginBlockResp

/**
 * 登录尝试服务接口
 *
 * 提供登录尝试记录管理：
 * - 记录登录尝试（成功/失败）
 * - 检查登录是否被阻止
 * - 获取失败次数
 * - 清理过期记录
 *
 * @author UIAM Team
 * @since 2026-02-07
 */
interface ILoginAttemptService {

    /**
     * 记录登录尝试
     *
     * @param request 登录尝试请求
     */
    fun recordAttempt(request: RecordLoginAttemptReq)

    /**
     * 检查登录是否被阻止
     *
     * @param tenantId 租户ID
     * @param username 用户名
     * @param ipAddress IP地址
     * @return 是否被阻止（如果被阻止，返回原因）
     */
    fun isLoginBlocked(tenantId: Long?, username: String, ipAddress: String): LoginBlockResp

    /**
     * 获取用户名在时间窗口内的失败次数
     *
     * @param tenantId 租户ID
     * @param username 用户名
     * @param minutes 时间窗口（分钟）
     * @return 失败次数
     */
    fun getFailureCount(tenantId: Long?, username: String, minutes: Int): Int

    /**
     * 获取IP在时间窗口内的失败次数
     *
     * @param ipAddress IP地址
     * @param minutes 时间窗口（分钟）
     * @return 失败次数
     */
    fun getFailureCountByIp(ipAddress: String, minutes: Int): Int

    /**
     * 清理过期的登录尝试记录
     *
     * @param days 保留天数
     */
    fun cleanupOldAttempts(days: Int)

    /**
     * 解除登录锁定
     *
     * @param tenantId 租户ID
     * @param username 用户名
     */
    fun unlockAccount(tenantId: Long?, username: String)

    /**
     * 按用户名取最近登录尝试流水（risk-alert-investigation P4 读取面）。
     *
     * tenantId 不过滤（传 null 查询）：告警可能落全局哨兵（跨租户路径），
     * 尝试行也可能散落多租户/0；供 audit 侧告警 LLM 调查摘要装配时间线。
     *
     * @param username 登录标识（用户名/邮箱/手机号）
     * @param limit 返回条数上限（按 attempt_time 降序）
     */
    fun listRecentByUsername(username: String, limit: Int): List<LoginAttemptSummary>

    /**
     * 租户内时间窗失败登录次数（security-digest P5 读取面）。
     *
     * 仅统计 tenant_id 显式等于该租户的行；跨租户路径（tenant_id=0/null）不计入。
     *
     * @param tenantId 租户内 id
     * @param since 窗口起点（含）
     */
    fun countFailedAttemptsByTenantSince(tenantId: Long, since: java.time.OffsetDateTime): Long
}
