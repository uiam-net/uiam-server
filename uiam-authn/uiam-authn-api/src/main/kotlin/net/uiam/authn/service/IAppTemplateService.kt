package net.uiam.authn.service

import net.uiam.authn.domain.req.TemplateInstantiateReq
import net.uiam.authn.domain.resp.AppTemplateResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.domain.resp.TemplateVerifyResp

/**
 * 应用模板服务接口（模板目录 + 实例化 + 配置校验）
 *
 * 模板是"从目录新建应用"的快捷入口：授权类型/scopes 由模板 protocol 决定，
 * 调用方只提供展示名与模板配置。
 *
 * @author UIAM Team
 * @since 2026-09-08
 */
interface IAppTemplateService {

    /**
     * 模板目录列表（全量，含停用占位模板标 enabled=false，按 sort_order 升序）。
     */
    fun listTemplates(): List<AppTemplateResp>

    /**
     * 从模板实例化应用。
     *
     * 以模板派生 [net.uiam.authn.domain.req.ApplicationCreateReq]
     * （name 默认模板名、appType 按 config 或默认 WEB、redirectUris 用 config 的 redirectUri、
     * grantTypes/scopes 按模板 protocol 推导），委托 [IApplicationAdminService.createApplication]
     * 完成创建，并把模板 protocol/template_code 回写到新应用上。
     *
     * 模板不存在/停用 → 业务异常（INVALID_PARAMETER）。
     *
     * @return 一次性密钥响应（原样透传 createApplication 的结果）
     */
    fun instantiate(tenantId: String, code: String, req: TemplateInstantiateReq): ApplicationSecretResp

    /**
     * 校验模板配置（实例化前的连接探测，checks 逐项聚合）。
     *
     * Task 8 起内部委托 TemplateVerifyService 按模板 protocol 真实探测
     * （OIDC discovery / HEADER domain / LINK launchUrl / SAML 占位），
     * 网络异常归一为 check(ok=false)，不抛；契约形状不变。
     */
    fun verifyConfig(code: String, req: TemplateInstantiateReq): TemplateVerifyResp
}
