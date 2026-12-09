package net.uiam.core.bridge

/**
 * 透传口令校验结果（legacy ERP sidecar bridge）
 *
 * - NOT_APPLICABLE: 身份源未启用透传认证，走本地口令校验；
 * - VERIFIED:       ERP 侧口令校验通过；
 * - REJECTED:       ERP 侧口令校验拒绝（adapter 业务拒绝，如口令不匹配）。
 *
 * 源不可达/超时（identity_source_unreachable）不在本枚举内表达：以
 * `ProblemException`（503）原样抛给调用方，不得折算为 REJECTED，也不得计为凭据失败。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
enum class PassThroughVerifyResult {
    NOT_APPLICABLE,
    VERIFIED,
    REJECTED,
}

/**
 * 透传认证口令校验端口（legacy ERP sidecar bridge）
 *
 * `pass_through_auth_enabled` 身份源的登录链路把口令校验代理给老 ERP
 * （经 Sidecar 隧道），UIAM 本地不落明文口令。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
interface IPassThroughPasswordVerifier {

    /**
     * 校验成员 [membershipId] 的登录口令 [rawPassword]。
     */
    fun verify(membershipId: Long, rawPassword: String): PassThroughVerifyResult
}
