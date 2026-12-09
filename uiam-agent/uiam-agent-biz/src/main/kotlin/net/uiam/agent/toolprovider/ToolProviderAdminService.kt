package net.uiam.agent.toolprovider

import org.jooq.Condition
import org.jooq.SortField
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.toolprovider.domain.req.ToolProviderCreateReq
import net.uiam.agent.toolprovider.domain.req.ToolProviderUpdateReq
import net.uiam.agent.toolprovider.domain.resp.ToolProviderPepCredentials
import net.uiam.agent.toolprovider.domain.resp.ToolProviderResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderRotateSecretResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderToolResp
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authn.domain.req.ApplicationCreateReq
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationSecretResp
import net.uiam.authn.service.IApplicationAdminService
import net.uiam.authn.service.IApplicationSecretService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.protectedresource.ToolProviderResourcesChangedEvent
import net.uiam.db.tables.AgentToolProviders
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.util.UUID

/**
 * 工具提供方管理面服务（UTIS v1 Task 5）。
 *
 * 职责：
 * - 提供方 CRUD（`/admv1/tool-providers` 下全端点，租户内 code 唯一，软删）；
 * - PEP M2M 应用供给（`createPepApplication=true` 时照 `BridgeSourceLifecycleService`
 *   语义建 SERVICE 应用，`custom_client_metadata.tool_pep_policy` 显式写满全部开关——
 *   `ToolPepPolicy.fromMetadata` 对缺席键默认放行，存储不得依赖该默认）；
 * - 一次性凭据（Review Focus 5）：明文 clientSecret 只随 create/rotate 当次响应出网，
 *   详情/列表/更新响应恒为 null，行上只存 PEP 应用内部 id，本服务零日志；
 * - 写路径（create/update/delete）发布 [ToolProviderResourcesChangedEvent]（Task 6）：
 *   提供方行参与 OIDC 动态受保护资源登记（status/resource_indicator 变化影响
 *   资源面），管理面改动必须同步失效 `ProtectedResourceRegistry` 的动态缓存。
 *
 * @author UIAM Team
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ToolProviderAdminService(
    private val repository: ToolProviderRepository,
    private val applicationAdminService: IApplicationAdminService,
    private val applicationSecretService: IApplicationSecretService,
    private val eventPublisher: ApplicationEventPublisher,
) {

    // ================================ create ================================

    open fun create(tenantId: Long, req: ToolProviderCreateReq): ToolProviderResp {
        val code = req.code.trim().lowercase()
        if (repository.findByCode(tenantId, code) != null) {
            throwError(ErrorCodeEnum.TOOL_PROVIDER_CODE_CONFLICT, "工具提供方编码已存在: $code")
        }
        val providerType = req.providerType.trim().lowercase()
        if (providerType !in VALID_PROVIDER_TYPES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 provider_type: ${req.providerType}")
        }

        val pepApplication: ApplicationSecretResp? = if (req.createPepApplication) {
            applicationAdminService.createApplication(tenantId.toString(), pepApplicationReq(code, req))
        } else {
            null
        }

        val identitySourceId = req.identitySourceUuid?.takeIf { it.isNotBlank() }?.let {
            repository.resolveIdentitySourceIdByUuid(tenantId, it)
                ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源不存在: $it")
        }

        val userId = RequestContext.getUserId()
        val record = ToolProviderRecord(
            id = repository.nextId(),
            uuid = UuidUtils.generateV7(),
            tenantId = tenantId,
            spaceId = RequestContext.getSpaceId(),
            code = code,
            displayName = req.displayName.trim(),
            providerType = providerType,
            resourceIndicator = req.resourceIndicator.trim(),
            mcpEndpoint = req.mcpEndpoint?.trim(),
            restBaseUrl = req.restBaseUrl?.trim(),
            pepApplicationId = pepApplication?.internalId,
            identitySourceId = identitySourceId,
            allowedClientTrustLevels = req.allowedClientTrustLevels?.let(JacksonUtils::convertJsonStr),
            allowedScopes = req.allowedScopes?.let(JacksonUtils::convertJsonStr),
            requireDpop = req.requireDpop,
            status = 1,
            createdBy = userId,
            updatedBy = userId,
        )
        repository.insert(record)
        // 写路径发布资源变更事件（Task 6）：新提供方行（status=1 + resource_indicator）
        // 即刻参与 OIDC 动态受保护资源登记
        eventPublisher.publishEvent(ToolProviderResourcesChangedEvent(tenantId))

        val resp = toResp(tenantId, record)
        // 一次性凭据只随创建响应出网（Review Focus 5）；此后任何读取都不装配
        return if (pepApplication != null) {
            resp.copy(
                pepCredentials = ToolProviderPepCredentials(
                    clientId = pepApplication.clientId
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "应用 clientId 缺失"),
                    clientSecret = pepApplication.clientSecret
                        ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "应用 clientSecret 缺失"),
                )
            )
        } else {
            resp
        }
    }

    /**
     * PEP M2M 应用创建请求（照 `BridgeSourceLifecycleService.sidecarApplicationReq` 形态）：
     * SERVICE 类型 + 仅 client_credentials + SA 载体 + tool_pep 标签；
     * `custom_client_metadata.tool_pep_policy` 显式写满默认值并随请求序列化。
     */
    private fun pepApplicationReq(code: String, req: ToolProviderCreateReq): ApplicationCreateReq {
        val codeSuffix = code.replace(Regex("[^a-z0-9]+"), "-").trim('-')
            .takeIf { it.isNotBlank() }
            ?: UUID.randomUUID().toString().take(8)
        return ApplicationCreateReq(
            code = "tool-pep-$codeSuffix",
            name = "工具提供方 · ${req.displayName.trim()}",
            description = "工具提供方「${req.displayName.trim()}」的 PEP 专用 M2M 应用（清单同步/PDP 委托校验/出站换票通道）",
            appType = APP_TYPE_SERVICE,
            grantTypes = listOf(GRANT_TYPE_CLIENT_CREDENTIALS),
            logoUrl = null,
            homeUrl = null,
            privacyUrl = null,
            termsUrl = null,
            tags = listOf(TAG_TOOL_PEP),
            spaceId = RequestContext.getSpaceId(),
            serviceAccountMemberType = SERVICE_ACCOUNT_MEMBER_TYPE,
            presetCustomClientMetadata = JacksonUtils.convertJsonStr(pepPolicyMetadata(code)),
        )
    }

    /**
     * `tool_pep_policy` 元数据。所有键显式写入（snake_case，与
     * [ToolPepPolicy.fromMetadata] 的读取键一致，测试回环）：三个 allow_* 开关
     * 缺席时 fromMetadata 默认放行，故即便与默认同值也落盘，策略不依赖缺席语义。
     */
    private fun pepPolicyMetadata(code: String): Map<String, Any> = mapOf(
        ToolPepPolicy.METADATA_KEY to mapOf(
            "enabled" to true,
            "allowed_provider_codes" to listOf(code),
            "allow_manifest_sync" to true,
            "allow_pdp_delegated_check" to true,
            "allow_outbound_token_broker" to false,
        ),
    )

    // ================================ read ================================

    open fun get(tenantId: Long, uuid: String): ToolProviderResp {
        val record = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $uuid")
        return toResp(tenantId, record)
    }

    open fun page(
        tenantId: Long,
        q: String?,
        providerType: String?,
        pageNum: Long,
        pageSize: Long,
        sort: String? = null
    ): PageResult<ToolProviderResp> {
        val page = repository.pageByFilter(
            tenantId,
            extraCondition(q, providerType),
            resolveSort(sort),
            PageRequests.clampPage(pageNum),
            PageRequests.clampSize(pageSize),
        )
        return PageResult.of(toRespList(tenantId, page.data), page.pagination.total, page.pagination.page, page.pagination.size)
    }

    /** q 关键词（code/display_name contains）+ providerType 等值；可移植 SQL（lower + like）。 */
    private fun extraCondition(q: String?, providerType: String?): Condition? {
        val t = AgentToolProviders.AGENT_TOOL_PROVIDERS
        val conditions = buildList {
            val keyword = q?.trim()?.lowercase()
            if (!keyword.isNullOrBlank()) {
                add(
                    t.CODE.lower().like("%$keyword%")
                        .or(t.DISPLAY_NAME.lower().like("%$keyword%"))
                )
            }
            val type = providerType?.trim()?.lowercase()
            if (!type.isNullOrBlank()) {
                add(t.PROVIDER_TYPE.eq(type))
            }
        }
        return conditions.reduceOrNull { acc, next -> acc.and(next) }
    }

    /** sort 白名单（code/display_name/created_at，`-` 前缀 = 倒序）；默认 created_at 倒序。 */
    private fun resolveSort(sort: String?): SortField<*> {
        val t = AgentToolProviders.AGENT_TOOL_PROVIDERS
        if (sort.isNullOrBlank()) return t.CREATED_AT.desc()
        val desc = sort.startsWith("-")
        val name = sort.removePrefix("-").trim()
        val field = when (name) {
            "code" -> t.CODE
            "display_name" -> t.DISPLAY_NAME
            "created_at" -> t.CREATED_AT
            else -> return t.CREATED_AT.desc()
        }
        return if (desc) field.desc() else field.asc()
    }

    // ================================ update / delete ================================

    open fun update(tenantId: Long, uuid: String, req: ToolProviderUpdateReq): ToolProviderResp {
        // status 值域只有 0（停用）/ 1（启用）：越界值此前会「只落行、不触 PEP 应用」，
        // 造成行与应用状态漂移——先在入口拒绝，绝不落任何部分更新
        val newStatus = req.status
        if (newStatus != null && newStatus !in 0..1) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 status: $newStatus（仅允许 0=停用 / 1=启用）")
        }
        val record = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $uuid")
        req.displayName?.let { record.displayName = it.trim() }
        req.mcpEndpoint?.let { record.mcpEndpoint = it.trim() }
        req.restBaseUrl?.let { record.restBaseUrl = it.trim() }
        req.allowedClientTrustLevels?.let { record.allowedClientTrustLevels = JacksonUtils.convertJsonStr(it) }
        req.allowedScopes?.let { record.allowedScopes = JacksonUtils.convertJsonStr(it) }
        req.requireDpop?.let { record.requireDpop = it }
        newStatus?.let {
            val oldStatus = record.status
            record.status = it
            // 状态传播（评审修复）：停用/启用提供方必须对称作用于 PEP M2M 应用——
            // 不然禁用提供方后凭据仍可换票（suspend 吊销存量 token + 停发新票）。
            // 请求未改状态或无 PEP 应用时不触应用。
            if (it != oldStatus) {
                record.pepApplicationId?.let { applicationId ->
                    if (it == 0) {
                        applicationAdminService.suspendApplication(applicationId.toString())
                    } else {
                        applicationAdminService.activateApplication(applicationId.toString())
                    }
                }
            }
        }
        record.updatedBy = RequestContext.getUserId()
        repository.update(record)
        // 状态/资源面变化传播（Task 6）：status 变化会改变动态受保护资源集
        eventPublisher.publishEvent(ToolProviderResourcesChangedEvent(tenantId))
        return toResp(tenantId, record)
    }

    /** 停用绑定的 PEP M2M 应用（吊销 token + 置停用）后软删提供方行。 */
    open fun delete(tenantId: Long, uuid: String) {
        val record = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $uuid")
        record.pepApplicationId?.let { applicationAdminService.suspendApplication(it.toString()) }
        repository.markDeleted(tenantId, uuid)
        // 软删即退出动态资源登记（Task 6）
        eventPublisher.publishEvent(ToolProviderResourcesChangedEvent(tenantId))
    }

    // ================================ rotateSecret ================================

    /**
     * 双密钥重叠轮换（照 `BridgeSourceLifecycleService.rotateSecret`）：新明文仅本次返回，
     * 旧密钥宽限并行；`agent_tool_providers` 行联动不变（表上无 secret 尾巴列，不回写）。
     */
    open fun rotateSecret(tenantId: Long, uuid: String): ToolProviderRotateSecretResp {
        val record = repository.findByUuid(tenantId, uuid)
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $uuid")
        val applicationId = record.pepApplicationId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "该工具提供方未绑定 PEP 应用，无法轮换密钥")

        val rotated = applicationSecretService.rotateSecret(applicationId.toString(), ApplicationSecretRotateReq())
        val clientId = applicationAdminService.getApplication(applicationId.toString())?.clientId
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "PEP 应用不存在: $applicationId")
        return ToolProviderRotateSecretResp(
            clientId = clientId,
            clientSecret = rotated.clientSecret,
            secretExposedAt = rotated.secretExposedAt,
            oldSecretExpiresAt = rotated.oldSecretExpiresAt,
        )
    }

    // ================================ listTools ================================

    /** 分页查询指定提供方名下的托管工具清单（用于控制台展开行与逐工具策略治理）。 */
    @Transactional(readOnly = true)
    open fun pageTools(
        tenantId: Long,
        providerUuid: String,
        q: String? = null,
        category: String? = null,
        syncStatus: String? = null,
        pageNum: Long = 1L,
        pageSize: Long = 50L,
    ): PageResult<ToolProviderToolResp> {
        val provider = repository.findByUuid(tenantId, providerUuid)
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $providerUuid")
        val providerId = provider.id
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在: $providerUuid")
        val page = repository.pageManagedToolsByProviderId(
            tenantId = tenantId,
            providerId = providerId,
            q = q,
            category = category,
            syncStatus = syncStatus,
            pageNum = PageRequests.clampPage(pageNum),
            pageSize = PageRequests.clampSize(pageSize),
        )
        return PageResult.of(
            page.data.map(::toToolResp),
            page.pagination.total,
            page.pagination.page,
            page.pagination.size,
        )
    }

    // ================================ Resp 装配 ================================

    /** 单行装配（详情/更新返回值）；`pep_credentials` 恒不在此装配。 */
    private fun toResp(tenantId: Long, record: ToolProviderRecord): ToolProviderResp =
        toRespList(tenantId, listOf(record)).first()

    /** 批量装配：application/space/identity_source uuid 与 tool_count 各一次批量查询（杜绝 N+1）。 */
    private fun toRespList(tenantId: Long, records: List<ToolProviderRecord>): List<ToolProviderResp> {
        if (records.isEmpty()) return emptyList()

        val appUuids = repository.resolveApplicationUuidsByIds(records.mapNotNull { it.pepApplicationId }.toSet())
        val spaceUuids = repository.resolveSpaceUuidsByIds(records.mapNotNull { it.spaceId }.toSet())
        val identitySourceUuids =
            repository.resolveIdentitySourceUuidsByIds(records.mapNotNull { it.identitySourceId }.toSet())
        val toolCounts = repository.countEnabledToolsByProviderIds(
            tenantId,
            records.mapNotNull { it.id }.toSet(),
        )

        return records.map { r ->
            ToolProviderResp(
                uuid = r.uuid ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具提供方 uuid 缺失"),
                code = r.code ?: "",
                displayName = r.displayName ?: "",
                providerType = r.providerType ?: "",
                resourceIndicator = r.resourceIndicator ?: "",
                mcpEndpoint = r.mcpEndpoint,
                restBaseUrl = r.restBaseUrl,
                spaceUuid = r.spaceId?.let { spaceUuids[it] },
                identitySourceUuid = r.identitySourceId?.let { identitySourceUuids[it] },
                pepApplicationUuid = r.pepApplicationId?.let { appUuids[it] },
                allowedClientTrustLevels = parseStringList(r.allowedClientTrustLevels) ?: emptyList(),
                allowedScopes = parseStringList(r.allowedScopes) ?: emptyList(),
                requireDpop = r.requireDpop,
                manifestSchemaVersion = r.manifestSchemaVersion,
                manifestHash = r.manifestHash,
                lastSyncedAt = r.lastSyncedAt,
                status = r.status,
                toolCount = r.id?.let { toolCounts[it] } ?: 0L,
                createdAt = r.createdAt,
                pepCredentials = null,
            )
        }
    }

    private fun toToolResp(row: ToolProviderRepository.ManagedToolRow): ToolProviderToolResp =
        ToolProviderToolResp(
            uuid = row.uuid?.takeIf { it.isNotBlank() } ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具 uuid 缺失"),
            name = row.name?.takeIf { it.isNotBlank() } ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具 name 缺失"),
            localName = row.localName,
            displayName = row.displayName,
            description = row.description,
            category = row.category,
            riskLevel = row.riskLevel ?: "read",
            requiredPermission = row.requiredPermission,
            dataClassification = row.dataClassification,
            outboundProviderCode = row.outboundProviderCode,
            defaultObligations = parseMap(row.defaultObligations),
            syncStatus = row.syncStatus ?: "active",
            status = row.status ?: 1,
        )

    private fun parseStringList(json: String?): List<String>? =
        json?.takeIf { it.isNotBlank() }
            ?.let { runCatching { JacksonUtils.parseList(it, String::class.java) }.getOrNull() }

    @Suppress("UNCHECKED_CAST")
    private fun parseMap(json: String?): Map<String, Any?>? =
        json?.takeIf { it.isNotBlank() }
            ?.let { runCatching { JacksonUtils.parseMap(it) as? Map<String, Any?> }.getOrNull() }

    private companion object {
        const val APP_TYPE_SERVICE = "SERVICE"
        const val GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials"
        const val SERVICE_ACCOUNT_MEMBER_TYPE = "SERVICE_ACCOUNT"
        const val TAG_TOOL_PEP = "tool_pep"

        /**
         * provider_type 值域（spec §4.4 key 1 / §5.1 数据模型，枚举固定小写）：
         * native_dual_mode | legacy_bridge | outbound_gateway。
         */
        val VALID_PROVIDER_TYPES = setOf("native_dual_mode", "legacy_bridge", "outbound_gateway")
    }
}
