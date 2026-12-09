package net.uiam.authn.service

import net.uiam.authn.domain.req.WebAuthnLoginReq
import net.uiam.authn.domain.req.WebAuthnRegistrationReq
import net.uiam.authn.domain.resp.WebAuthnCredentialResp
import net.uiam.authn.domain.resp.WebAuthnLoginResp
import net.uiam.authn.domain.resp.WebAuthnRegistrationResp

/**
 * WebAuthn/Passkey 服务接口
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
interface IWebAuthnService {

    /**
     * 开始 Passkey 注册流程
     *
     * 生成注册挑战，返回给客户端进行注册
     *
     * @param tenantId 租户ID
     * @param userId 用户ID
     * @param displayName 显示名称
     * @return 注册挑战响应
     */
    fun startRegistration(
        tenantId: Long,
        userId: Long,
        displayName: String
    ): WebAuthnRegistrationResp

    /**
     * 完成 Passkey 注册
     *
     * 用 webauthn4j 全量验证 attestation（挑战/origin/rpIdHash/UP-UV/公钥材料），
     * 保存凭证公钥；任一校验不过即业务异常，不落库
     *
     * @param request 注册完成请求
     * @param tenantId 租户ID
     * @param userId 用户ID（membershipId）
     * @param requestHost 请求域名（origin 绑定：clientDataJSON.origin 必须为 `https://{host}`）
     * @return 注册结果
     */
    fun finishRegistration(request: WebAuthnRegistrationReq, tenantId: Long, userId: Long, requestHost: String?): Boolean

    /**
     * 完成 Passkey 注册（带 HTTP Origin 头校验）
     *
     * @param request 注册完成请求
     * @param tenantId 租户ID
     * @param userId 用户ID（membershipId）
     * @param requestHost 请求域名（兜底上下文）
     * @param requestOrigin HTTP Origin 请求头（必填，须命中显式白名单且 host 匹配 rpId）
     * @return 注册结果
     */
    fun finishRegistration(
        request: WebAuthnRegistrationReq,
        tenantId: Long,
        userId: Long,
        requestHost: String?,
        requestOrigin: String?
    ): Boolean = finishRegistration(request, tenantId, userId, requestHost)

    /**
     * 开始 Passkey 登录流程
     *
     * 生成登录挑战，返回给客户端进行认证
     *
     * @param tenantId 租户ID
     * @param userIdentifier 用户标识（可选，用户名或邮箱）
     * @param requestHost 请求域名（RP-ID 域名铁律：必须是 rpId 的可注册域后缀，spec §7）
     * @return 登录挑战响应
     */
    fun startLogin(
        tenantId: Long,
        userIdentifier: String?,
        requestHost: String?
    ): WebAuthnLoginResp

    /**
     * 开始 Passkey 登录流程（带可选 HTTP Origin 头校验）
     *
     * 当客户端发送了 HTTP Origin 头（[requestOrigin] 非 null）时，按显式白名单与 rpId 硬校验；
     * 仅在未携带 Origin 头时退回 [requestHost] 校验（兼容无 Origin 头的服务端/单测调用）。
     */
    fun startLogin(
        tenantId: Long,
        userIdentifier: String?,
        requestHost: String?,
        requestOrigin: String?
    ): WebAuthnLoginResp = startLogin(tenantId, userIdentifier, requestHost)

    /**
     * 完成 Passkey 登录
     *
     * 用 webauthn4j 全量验证 assertion（签名/挑战全等/origin 绑定 rpId+host/signCount 单调），
     * 挑战单次消费；任一校验不过即业务异常，不产 token
     *
     * @param request 登录完成请求
     * @param requestHost 请求域名（origin 绑定：clientDataJSON.origin 必须为 `https://{host}`）
     * @return 登录结果
     */
    fun finishLogin(request: WebAuthnLoginReq, requestHost: String?): WebAuthnLoginResp

    /**
     * 完成 Passkey 登录（带 HTTP Origin 头校验）
     *
     * @param request 登录完成请求
     * @param requestHost 请求域名（兜底上下文）
     * @param requestOrigin HTTP Origin 请求头（必填，须命中显式白名单且 host 匹配 rpId）
     * @return 登录结果
     */
    fun finishLogin(
        request: WebAuthnLoginReq,
        requestHost: String?,
        requestOrigin: String?
    ): WebAuthnLoginResp = finishLogin(request, requestHost)

    /**
     * 获取用户的 Passkey 列表
     *
     * @param userId 用户ID
     * @return Passkey 列表
     */
    fun getUserCredentials(userId: Long): List<WebAuthnCredentialResp>

    /**
     * 删除 Passkey
     *
     * @param userId 用户ID
     * @param credentialId 凭证ID
     * @return 是否删除成功
     */
    fun deleteCredential(userId: Long, credentialId: String): Boolean

    /**
     * 更新 Passkey 显示名称
     *
     * @param userId 用户ID
     * @param credentialId 凭证ID
     * @param displayName 新的显示名称
     * @return 是否更新成功
     */
    fun updateDisplayName(userId: Long, credentialId: String, displayName: String): Boolean
}
