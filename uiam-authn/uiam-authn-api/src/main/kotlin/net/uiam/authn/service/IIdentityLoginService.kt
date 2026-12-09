package net.uiam.authn.service

import net.uiam.authn.domain.req.IdentityLoginReq
import net.uiam.authn.domain.resp.LoginResp
import net.uiam.authn.domain.resp.TenantInfo

/**
 * 身份登录服务（使用新身份模型）
 *
 * v3.0 架构升级：
 * - 优先从 RequestContext 获取 tenantId（子域名 / ?tenant_id= 已设置）
 * - 在租户范围内查找 membership（通过 username/email/phone）
 * - 使用 membershipId 验证凭证
 * - JWT Token 包含 membership_id（user_id 保持向后兼容）
 *
 * 基于 membership + credential 模型（identity 作为可选关联）
 *
 * @author UIAM Team
 * @since 2026-03-21
 * @updated 2026-04-02 适配单层 Membership 模型
 */
interface IIdentityLoginService {

    /**
     * 身份登录
     *
     * v3.0 登录流程：
     * 1. 从 RequestContext 获取 tenantId（子域名 / ?tenant_id=）
     * 2. 通过 identifier 在租户范围内查找 membership（username/email/phone）
     * 3. 使用 membershipId 验证密码（credentialService.verifyPasswordForMembership）
     * 4. 生成 JWT Token（包含 membership_id）
     *
     * 回退兼容：如果 RequestContext 无租户，支持 tenantCode 参数或全局 Identity 查找
     *
     * **已废弃**：`POST /v1/login` 的服务端实现入口。新接入请使用认证流程编排 API
     * （POST /v1/authn/flow-instances，IDENTIFICATION stage 驱动验密；与本项目路径
     * 共享同一 [net.uiam.authn.service.impl.CrossTenantCredentialDiscovery]），
     * 迁移指引见 `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；实现行为保持不变，
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param request 登录请求
     * @return 登录响应
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    fun login(request: IdentityLoginReq): LoginResp

    /**
     * 查询用户可用的租户列表
     *
     * 根据登录标识符（邮箱/手机号）查询该用户在哪些租户中有成员关系
     *
     * @param identifier 登录标识符（邮箱/手机号）
     * @return 可用的租户列表
     */
    fun getAvailableTenants(identifier: String): List<TenantInfo>

    /**
     * 使用指定租户登录
     *
     * 用户在登录后选择租户，使用该租户签发 Token
     *
     * **已废弃**：`POST /v1/login/select-tenant`（完整重登路径）的服务端实现入口。
     * 新接入请使用认证流程编排 API（TENANT_SELECTION stage 统一驱动租户选择），
     * 迁移指引见 `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；实现行为保持不变，
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param request 登录请求（identifier + password）
     * @param tenantCode 选择的租户代码
     * @param spaceCode 选择的空间代码（可选，不传则使用默认空间）
     * @return 登录响应（包含 Token）
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    fun loginWithTenant(
        request: IdentityLoginReq,
        tenantCode: String,
        spaceCode: String?
    ): LoginResp

    /**
     * 凭 selectionToken 免密选择租户登录
     *
     * 多租户用户登录（未指定租户）密码验证通过后，/v1/login 会返回
     * requiresTenantSelection=true + selectionToken；用户选择租户后凭
     * selectionToken（无需重新提交密码）换取目标租户的 token。
     *
     * selectionToken 一次性、5 分钟有效、绑定登录标识符；目标租户必须在
     * 签发 token 时已通过密码验证的候选集合内。
     *
     * **已废弃**：`POST /v1/login/select-tenant`（免密路径）的服务端实现入口。
     * 新接入请使用认证流程编排 API（TENANT_SELECTION stage 统一驱动租户选择，
     * 候选集合由 flow 会话 passed_evidence 承载），迁移指引见
     * `docs/deprecations/2026-09-authn-flow-migration.md`。
     *
     * 迁移窗口语义：本版本仅标记废弃，不移除；实现行为保持不变，
     * 至少保留 2 个大版本后再评估下线。
     *
     * @param selectionToken 登录响应下发的临时凭证
     * @param identifier 登录标识符（与凭证绑定校验）
     * @param tenantCode 选择的租户代码
     * @param spaceCode 选择的空间代码（可选）
     * @return 登录响应（包含 Token）
     */
    @Deprecated(
        "使用 POST /v1/authn/flow-instances 认证流程编排；迁移指引见 docs/deprecations/2026-09-authn-flow-migration.md",
        replaceWith = ReplaceWith("认证流程编排 API")
    )
    fun loginWithSelectionToken(
        selectionToken: String,
        identifier: String,
        tenantCode: String,
        spaceCode: String?
    ): LoginResp

    /**
     * 使用指定空间登录
     *
     * 用户在登录后选择空间，使用该空间签发 Token
     *
     * @param request 登录请求（identifier + password）
     * @param tenantCode 租户代码
     * @param spaceCode 空间代码
     * @return 登录响应（包含 Token）
     */
    fun loginWithSpace(
        request: IdentityLoginReq,
        tenantCode: String,
        spaceCode: String
    ): LoginResp
}
