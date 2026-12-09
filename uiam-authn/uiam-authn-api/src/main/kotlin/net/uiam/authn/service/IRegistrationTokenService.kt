package net.uiam.authn.service

import net.uiam.authn.domain.req.RegistrationTokenIssueReq
import net.uiam.authn.domain.resp.RegistrationTokenResp
import net.uiam.authn.domain.resp.RegistrationTokenSecretResp

/**
 * RFC 7591 初始访问令牌服务（S091 动态客户端注册）
 *
 * - 签发/列表/吊销：管理端（/admv1/registration-tokens）
 * - 消费：`/oidc/register` DCR 端点（protocol-oidc 经本接口解耦，不依赖 authn-biz）
 *
 * @author UIAM Team
 * @since 2026-09-17
 */
interface IRegistrationTokenService {

    /**
     * 签发注册令牌（归属 tenantId 租户）。
     *
     * 返回一次性响应：明文 `rt-` 令牌仅本次返回，服务端只存 SHA-256 哈希。
     */
    fun issue(tenantId: String, request: RegistrationTokenIssueReq): RegistrationTokenSecretResp

    /** 本租户令牌列表（签发时间倒序）。 */
    fun list(tenantId: String): List<RegistrationTokenResp>

    /** 吊销令牌（status 1→0）；不存在或不属于本租户返回 false。 */
    fun revoke(tenantId: String, uuid: String): Boolean

    /**
     * DCR 端点只读校验令牌（不累加使用次数）：存在/有效/未过期/未超限，
     * 返回注册归属与 scope 白名单。失败一律抛业务异常（401 语义），由端点转
     * RFC 7591 错误体。metadata 校验通过前绝不烧使用次数——集成方反复修正
     * metadata 不应被扣额度；真正的额度扣减在 [consumeRegistration]。
     */
    fun peekForRegistration(presentedToken: String): RegistrationTokenConsume

    /**
     * DCR 端点守卫式原子消费（use_count+1）：谓词含「有效/未过期/未超限」，
     * 并发竞态由单条 UPDATE 兜底；返回 false = 已被并发耗尽。
     */
    fun consumeRegistration(tokenUuid: String): Boolean

    /** 校验/消费结果：动态注册的应用归属该租户，scope 申请须为 allowedScopes 子集 */
    data class RegistrationTokenConsume(
        val tenantId: Long,
        val tokenUuid: String,
        /** null = 使用平台默认 scope 集 */
        val allowedScopes: List<String>?
    )
}
