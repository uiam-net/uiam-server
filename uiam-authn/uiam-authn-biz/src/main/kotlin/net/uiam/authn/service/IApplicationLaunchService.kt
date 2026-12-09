package net.uiam.authn.service

import net.uiam.authn.domain.UserLaunchContext
import net.uiam.authn.domain.resp.ApplicationLaunchResp
import net.uiam.authn.domain.entity.ApplicationEntity

/**
 * 应用 SSO 启动服务接口（app-protocol-adapter Task 5）
 *
 * 按应用协议（[AppProtocol]）分发启动产物：OIDC→授权端点 REDIRECT、LINK/HEADER→homeUrl
 * REDIRECT、SAML/LDAP_SERVER→业务异常（后续版本提供）。本接口放 biz 模块
 * （同 [IApplicationKeyInternalService] 惯例）：入参 [ApplicationEntity] 是 biz 层实体，
 * authn-api 不依赖 biz，接口无法上移。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
interface IApplicationLaunchService {

    /**
     * 为可见应用构造 SSO 启动响应。
     *
     * @param tenantId 租户 uuid（Task 6 组装授权端点绝对地址时消费）
     * @param app 已通过可见性校验的应用实体
     * @param user 当前用户上下文（login_hint / P2 SAML 表单字段来源）
     * @return 启动响应（REDIRECT/POST 绑定）；协议不可启动 → 业务异常（APPLICATION_NOT_LAUNCHABLE）
     */
    fun launch(tenantId: String, app: ApplicationEntity, user: UserLaunchContext): ApplicationLaunchResp
}
