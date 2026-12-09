package net.uiam.authn.service

import net.uiam.authn.domain.dto.ApiKeyIntrospectResp
import net.uiam.authn.domain.dto.ApiKeyLiveStatus
import net.uiam.authn.domain.dto.CreateApiKeyReq
import net.uiam.authn.domain.dto.CreateApiKeyResp
import net.uiam.authn.domain.dto.ApiKeyItemResp
import tech.zhenbei.unilibs.rest.pagination.PageResult

interface IPersonalApiKeyService {

    /**
     * 创建 API Key，返回完整 Key（只此一次）
     *
     * @param membershipId 凭证所属的 membership：
     *   - roleScope="full" 时为用户自己的 membershipId
     *   - roleScope="custom" 时为租户 Service Account 的 membershipId
     * @param tenantId 租户ID
     * @param req 创建请求
     * @param createdBy 创建者 membership ID（管理隔离）
     */
    fun createApiKey(membershipId: Long, tenantId: Long, req: CreateApiKeyReq, createdBy: Long): CreateApiKeyResp

    /**
     * 列出当前用户创建的所有 API Key（不含完整 Key）
     *
     * 统一按 createdBy 查询，无论 key 存储在用户 membership 还是 SA 下。
     *
     * @param createdBy 创建者 membership ID
     * @param tenantId 租户ID
     */
    fun listApiKeys(createdBy: Long, tenantId: Long): List<ApiKeyItemResp>

    /**
     * 个人 API Key 列表（统一查询标准入口，/v1/user/apikeys）。
     *
     * 统一按 createdBy 查询（管理隔离基线在仓储层强制追加），DB 侧分页。
     * filter 为 AND-only RSQL（ApiKeyRsqlFilterAdapter 白名单编译），sort 为
     * `a,-b` 白名单排序。无 q 关键词：name 存于 secret_metadata JSON 内容，
     * 无跨 MySQL/PostgreSQL 一致的 JSON contains 方案，故明确不支持。
     *
     * @param createdBy 创建者 membership ID
     */
    fun pageApiKeysByFilter(
        createdBy: Long,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ApiKeyItemResp>

    /**
     * 撤销 API Key
     *
     * @param apiKeyId API Key UUID
     * @param createdBy 创建者 membership ID，null 表示管理员撤销（跳过 creator 校验）
     */
    fun revokeApiKey(apiKeyId: String, createdBy: Long?)

    /**
     * 内省 API Key 有效性（公开接口，无需认证）
     *
     * 租户的第三方服务调用此方法验证 SK，返回结果可本地缓存（建议 TTL 5 分钟）。
     */
    fun introspectApiKey(rawKey: String): ApiKeyIntrospectResp

    /**
     * 按 uuid 查询 API Key 实时状态（UTIS v1 Task 9，PDP 实时吊销门禁专用）。
     *
     * 查无此 key → null；命中后按 [introspectApiKey] 同一语义核验
     * （isActive/isExpired + 创建者/主体/租户状态），任一不满足 → active=false。
     *
     * @param uuid 凭证记录 uuid（非原始 key）
     */
    fun getApiKeyLiveStatus(uuid: String): ApiKeyLiveStatus?
}
