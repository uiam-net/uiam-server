package net.uiam.authn.service

import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationUpdateReq
import net.uiam.authn.domain.resp.ApplicationResp
import net.uiam.authn.domain.resp.ApplicationSecretResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

/**
 * 应用管理服务接口（管理员功能）
 *
 * 提供应用的 CRUD 操作和密钥管理功能
 *
 * @author UIAM Team
 */
interface IApplicationAdminService {

    /**
     * 创建应用。
     *
     * 返回一次性密钥响应（ApplicationSecretResp）：明文 client_secret 仅本次返回，
     * 此后系统只存 {bcrypt} 哈希，不可再次查看。
     */
    fun createApplication(tenantId: String, request: ApplicationCreateReq): ApplicationSecretResp

    /**
     * 创建动态注册应用（RFC 7591 DCR，S091）。
     *
     * 与 createApplication 同链路同权同责，仅额外落 registration_source /
     * registration_token_uuid 两列（治理回溯：管理台按来源标注、按令牌审计）。
     */
    fun createDynamicApplication(
        tenantId: String,
        request: ApplicationCreateReq,
        registrationSource: String,
        registrationTokenUuid: String?
    ): ApplicationSecretResp

    /**
     * 查询应用详情
     */
    fun getApplication(id: String): ApplicationResp?

    /**
     * 查询应用列表（分页）
     */
    fun listApplications(tenantId: String, current: Long, size: Long): Pair<List<ApplicationResp>, Long>

    /**
     * 应用列表（统一查询标准入口，/admv1/applications）。
     *
     * filter 为 AND-only RSQL（ApplicationRsqlFilterAdapter 白名单编译），
     * q 为关键词 contains，sort 为 `a,-b` 白名单排序；tenant 基线在仓储层强制追加。
     */
    fun pageApplicationsByFilter(
        tenantId: Long,
        filter: String?,
        q: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long,
        tag: String? = null
    ): PageResult<ApplicationResp>

    /**
     * 更新应用
     */
    fun updateApplication(id: String, request: ApplicationUpdateReq): ApplicationResp?

    /**
     * 重置应用密钥。
     *
     * 返回一次性密钥响应：新明文 secret 仅本次返回；旧 secret 随落库哈希替换立即失效。
     */
    fun resetSecret(id: String): ApplicationSecretResp?

    /**
     * 删除应用
     */
    fun deleteApplication(id: String): Boolean

    /**
     * 停用应用（integration-scenarios 024）：status → 0，并撤销该应用全部活跃 token
     * （授权记录删除 + jti 黑名单）。停用后 client_credentials 换新 token 401、
     * 存量 token 即时 401、introspection active:false。
     *
     * @return 更新后的应用；应用不存在返回 null
     */
    fun suspendApplication(id: String): ApplicationResp?

    /**
     * 重新启用应用（integration-scenarios 024）：status → 1，恢复换 token 能力。
     */
    fun activateApplication(id: String): ApplicationResp?

    /**
     * 吊销应用全部 token（integration-scenarios 036）：按 registered_client_id
     * 删授权记录 + 逐条 jti 写黑名单。
     *
     * @return 撤销的授权记录条数
     */
    fun revokeAllTokens(id: String): Int

    /**
     * 查询应用的 Token 列表
     */
    fun listTokens(id: String): List<Map<String, Any>>

    /**
     * 上传应用公钥 JWK Set（integration-scenarios 025，private_key_jwt 客户端认证）。
     *
     * 全量替换语义；仅接受公钥材料（RSA: kty/kid/n/e，EC: kty/kid/crv/x/y），
     * 私钥字段（d/p/q/dp/dq/qi/k）直接拒绝。落 `authn_applications.jwk_set`。
     *
     * @return 落库后的 kid 列表
     */
    fun uploadJwks(id: String, keys: List<Map<String, String>>): List<String>

    /**
     * 查看应用登记的公钥 JWK Set（025）。
     *
     * @return 公钥对象列表（无私钥材料；未登记返回空列表）
     */
    fun getJwks(id: String): List<Map<String, String>>

    /**
     * 按 kid 删除单个公钥（025，轮换收尾）。至少须保留一个公钥，
     * 删最后一个会使 private_key_jwt 应用无法认证——全量清理请走 PUT 空集外的正式下线流程。
     *
     * @return 剩余 kid 列表
     */
    fun deleteJwk(id: String, kid: String): List<String>

    /**
     * 解析应用对应 Service Account 的 membership 内部 id。
     *
     * 仅 M2M（SERVICE）应用在创建时自动建 SA membership；非 M2M 应用返回 null。
     * 供应用视角的角色管理（PUT/GET /admv1/applications/{id}/roles）解析机器主体，
     * 内部 id 不出 HTTP 契约。
     */
    fun findServiceAccountMembershipId(id: String): Long?
}
