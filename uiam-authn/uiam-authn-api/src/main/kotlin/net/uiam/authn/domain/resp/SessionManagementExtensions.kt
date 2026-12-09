package net.uiam.authn.domain.resp

/**
 * 会话管理扩展方法
 *
 * @author UIAM Team
 * @since 2026-03-09
 */

/**
 * 转换为 SystemSessionResp（自转换）
 */
fun SystemSessionResp.toResp(): SystemSessionResp = this

/**
 * 转换为 OnlineUserResp（自转换）
 */
fun OnlineUserResp.toResp(): OnlineUserResp = this
