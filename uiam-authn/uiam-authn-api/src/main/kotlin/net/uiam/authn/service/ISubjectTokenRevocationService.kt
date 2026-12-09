package net.uiam.authn.service

/**
 * 主体级 token 撤销服务（integration-scenarios 018/024/036）
 *
 * 撤销基建（Redis jti 黑名单 + authn_oauth2_authorizations 授权记录）此前只有
 * /v1/logout 一条写入口；成员禁用/应用停用删除等生命周期操作与撤销体系完全脱节——
 * 禁用后存量 access token 在 TTL 内继续可用、refresh 链最长可续命 30 天。
 *
 * 本服务收口"按主体批量断流"：
 * - 人类主体（membership）：按 principal_name 删授权记录（access+refresh 一并失效）
 *   + 该主体已知活跃 jti 写黑名单（TTL=token 剩余期）；
 * - 机器主体（application/registered_client）：按 registered_client_id 删全部授权
 *   + 逐条解析 access token 的 jti 写黑名单。
 *
 * 接口定义在 authn-api：core-biz（membership/identity 生命周期）只依赖 authn-api，
 * 经 ObjectProvider 注入，实现缺失（如裁剪部署）时生命周期操作不因此失败。
 *
 * @author UIAM Team
 */
interface ISubjectTokenRevocationService {

    /**
     * 撤销某 membership 的全部 token（授权记录 + 已知活跃 jti 黑名单）。
     *
     * @param tenantId 归属租户（活跃 jti 桶按租户 code 分桶，服务内部换算）
     * @param membershipId membership 内部 id
     * @param username 登录名（password grant 授权记录的 principal_name）
     * @param membershipUuid membership uuid（撤销事件只发标识不发内部 id）
     * @return 撤销的授权记录条数
     */
    fun revokeMembershipTokens(
        tenantId: Long,
        membershipId: Long,
        username: String?,
        membershipUuid: String? = null
    ): Int

    /**
     * 撤销某应用（registered_client）的全部 token：删授权记录 + 逐条 jti 拉黑。
     * 应用停用/删除/管理员吊销全部 token 共用。
     *
     * @param registeredClientId authn_applications.id（授权表 registered_client_id 存的是它）
     * @return 撤销的授权记录条数
     */
    fun revokeClientTokens(registeredClientId: String): Int
}
