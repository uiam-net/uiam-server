package net.uiam.authn.service

import net.uiam.authn.domain.resp.OneTimePasswordResp

/**
 * 一次性密码服务（HR 签发重置密码流，D2/D4/D6）。
 *
 * - [issueForMembership]：管理端为成员签发一次性密码（无凭证行新建、有则替换哈希
 *   并打 24 小时有效期标记）；
 * - [changePasswordWithOneTimePassword]：员工持一次性密码改密（未登录端点）；
 *   校验通过后写入新哈希并清除标记（经 [ICredentialBaseService.updatePassword] 的
 *   D7 漏斗），失败按登录失败计入防爆破锁定。
 *
 * 明文只在 [OneTimePasswordResp] 中出现一次，任何路径不得写入日志。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IOneTimePasswordService {

    /**
     * 为成员签发一次性密码。
     *
     * @param membershipId 成员内部 id
     * @param tenantId 成员所属租户内部 id（凭证行 tenant_id）
     * @param identifier 凭证标识（用户名）
     * @param issuedByMembershipUuid 签发者 membership uuid（审计标记用，可空）
     * @return 一次性明文 + 失效时间
     */
    fun issueForMembership(
        membershipId: Long,
        tenantId: Long,
        identifier: String,
        issuedByMembershipUuid: String? = null,
    ): OneTimePasswordResp

    /**
     * 持一次性密码改密（D6）。
     *
     * 校验：凭证带未过期的一次性标记且一次性密码匹配；新密码过空间密码策略、
     * 不等于一次性密码。无标记 / 已过期 / 不匹配一律 `invalid_credentials`
     * 并计入登录失败锁定。成功返回 204（无响应体）。
     *
     * [tenantCode] 可选（wire 上托管登录页只在收集到租户码时才携带）：
     * 缺省时按 identifier 跨租户解析成员——恰一个候选 → 继续；多候选 →
     * `validation_error`（detail 要求补 tenant_code）；无候选 → `invalid_credentials`。
     */
    fun changePasswordWithOneTimePassword(
        tenantCode: String?,
        identifier: String,
        oneTimePassword: String,
        newPassword: String,
    )
}
