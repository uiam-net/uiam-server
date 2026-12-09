package net.uiam.agent.toolprovider

import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.agent.toolprovider.domain.req.ManifestTool
import net.uiam.agent.toolprovider.domain.req.OrgMembersResolveReq
import net.uiam.agent.toolprovider.domain.req.ToolProviderManifestReq
import net.uiam.agent.toolprovider.domain.resp.OrgMembersResolveResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderDiscoverItem
import net.uiam.agent.toolprovider.domain.resp.ToolProviderDiscoverResp
import net.uiam.agent.toolprovider.domain.resp.ToolProviderManifestSyncResp
import net.uiam.authn.domain.model.ToolPepPolicy
import net.uiam.authz.domain.req.PermissionCreateReq
import net.uiam.authz.domain.resp.PermissionResp
import net.uiam.authz.service.ITenantPermissionService
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.service.protectedresource.ToolProviderResourcesChangedEvent
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import tech.zhenbei.unilibs.common.util.json.JacksonUtils
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.time.OffsetDateTime
import java.time.ZoneOffset

/**
 * 工具提供方运行面服务（UTIS v1 Task 6 清单同步 + Task 7 发现/成员解析）。
 *
 * - `syncManifest`（Task 6，`PUT /v1/tool-providers/{code}/manifest`）语义（spec §4.4 / Task 6 brief）：
 * - 校验链 fail-closed：`callerPolicy.enabled` && `allowManifestSync` &&
 *   `providerCode ∈ allowedProviderCodes`（空集 = 不限制）；
 * - `resource_indicator` 白名单（`accepted_resource_indicators` 非空时）+ 与库内行一致
 *   （行上为空时首次同步即绑定，此后不可漂移）；
 * - 提供方行回写 `display_name/provider_type/mcp_endpoint/rest_base_url/
 *   manifest_schema_version/manifest_hash/last_synced_at`；
 * - 工具幂等 upsert（按 `(tenant_id, name)`）：新增 `handler_type=EXTERNAL_PEP`、
 *   `sync_status='active'`；已存在只更清单元数据列，**status 永不动**、
 *   `risk_level` 只严不宽（秩 read < write < destructive < external_egress）；
 * - 清单消失的托管工具（`sync_status != 'manual'`）置 `sync_status='stale'`；
 * - 权限码幂等补齐：按 code 查（`pageByFilter` 关键词 + 精确匹配），缺则建、
 *   **已有绝不更新**；
 * - `manifest_hash` = 递归排序键规范化 JSON 的 sha256（与
 *   `ToolExecutionService.argumentsDigest` 同为排序键 + SHA-256 hex 思路；
 *   argumentsDigest 只做顶层排序且用 Map.toString，对含嵌套结构的清单不构成
 *   规范化 JSON，故本服务自实现递归规范化，见 [canonicalJson]）；
 * - 末尾发布 [ToolProviderResourcesChangedEvent]（OIDC 动态受保护资源缓存失效源）。
 *
 * - `discover` / `resolveOrgMembers`（Task 7）语义见各自方法 doc。
 *
 * @author UIAM Team
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ToolProviderRuntimeService(
    private val repository: ToolProviderRepository,
    private val tenantPermissionService: ITenantPermissionService,
    private val eventPublisher: ApplicationEventPublisher,
    private val orgMemberResolveQuery: OrgMemberResolveQuery,
) {

    open fun syncManifest(
        tenantId: Long,
        callerPolicy: ToolPepPolicy,
        providerCode: String,
        req: ToolProviderManifestReq,
    ): ToolProviderManifestSyncResp {
        // 1. 调用方校验链（guard 已解析 policy，此处对齐复验，fail-closed）
        if (!callerPolicy.enabled || !callerPolicy.allowManifestSync) {
            throwError(ErrorCodeEnum.TOOL_PROVIDER_FORBIDDEN, "该凭证不允许清单同步")
        }
        if (callerPolicy.allowedProviderCodes.isNotEmpty() && providerCode !in callerPolicy.allowedProviderCodes) {
            throwError(ErrorCodeEnum.TOOL_PROVIDER_FORBIDDEN, "调用方未获准对接该工具提供方: $providerCode")
        }

        // 2. 提供方行（租户内 code 解析 + 启用校验，fail-closed）
        val provider = repository.findByCode(tenantId, providerCode)?.takeIf { it.status == 1 }
            ?: throwError(ErrorCodeEnum.TOOL_PROVIDER_NOT_FOUND, "工具提供方不存在或已停用: $providerCode")

        // 3. 清单声明校验：provider_type 枚举 + resource_indicator 白名单/绑定一致性
        val providerType = req.providerType.trim().lowercase()
        if (providerType !in VALID_PROVIDER_TYPES) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 provider_type: ${req.providerType}")
        }
        val resourceIndicator = req.resourceIndicator.trim()
        if (resourceIndicator.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "resource_indicator 不能为空")
        }
        if (callerPolicy.acceptedResourceIndicators.isNotEmpty() && resourceIndicator !in callerPolicy.acceptedResourceIndicators) {
            throwError(ErrorCodeEnum.TOOL_PROVIDER_FORBIDDEN, "resource_indicator 不在调用方白名单内")
        }
        val boundIndicator = provider.resourceIndicator?.trim()
        if (!boundIndicator.isNullOrEmpty() && boundIndicator != resourceIndicator) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "resource_indicator 与该提供方已绑定值不一致（首次同步即绑定）: $resourceIndicator")
        }
        req.tools.forEach { tool ->
            val riskLevel = tool.riskLevel.trim().lowercase()
            if (riskLevel !in RISK_LEVEL_RANKS.keys) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "非法 risk_level: ${tool.riskLevel}")
            }
        }

        // 4. 清单空间解析（工具/权限落点；tenant 谓词强制）
        val spaceId = repository.resolveSpaceIdByCode(tenantId, req.spaceCode.trim())
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "空间不存在: ${req.spaceCode}")

        // 5. manifest_hash：递归排序键规范化 JSON 的 sha256（键序无关）
        val manifestHash = canonicalJsonSha256(manifestPayload(req))

        // 6. 提供方行回写（未绑定的 resource_indicator 首次同步即绑定）
        if (boundIndicator.isNullOrEmpty()) {
            provider.resourceIndicator = resourceIndicator
        }
        provider.displayName = req.displayName.trim()
        provider.providerType = providerType
        provider.mcpEndpoint = req.mcpEndpoint?.trim()?.takeIf { it.isNotEmpty() }
        provider.restBaseUrl = req.restBaseUrl?.trim()?.takeIf { it.isNotEmpty() }
        provider.manifestSchemaVersion = req.schemaVersion.trim()
        provider.manifestHash = manifestHash
        provider.lastSyncedAt = OffsetDateTime.now(ZoneOffset.UTC)
        provider.updatedBy = RequestContext.getUserId()
        repository.updateManifestSyncState(provider)

        // 7. 工具幂等 upsert
        var toolsCreated = 0L
        var toolsUpdated = 0L
        val manifestToolNames = HashSet<String>()
        req.tools.forEach { tool ->
            val name = tool.name.trim()
            if (name.isEmpty()) {
                throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具 name 不能为空")
            }
            manifestToolNames.add(name)
            val existing = repository.findManagedToolByName(tenantId, name)
            if (existing == null) {
                repository.insertManagedTool(managedToolRow(tenantId, spaceId, provider.id!!, tool, name))
                toolsCreated++
            } else {
                // 归属校验 fail-closed：不得借清单改写他方托管工具（防跨提供方探测/篡改）
                if (existing.providerId != null && existing.providerId != provider.id) {
                    throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具已被其他提供方纳管: $name")
                }
                // 收养（provider_id 为空的未纳管行）只允许 EXTERNAL_PEP 形态——即 provider_id
                // 出现之前登记的外部 PEP 行；其他 handler_type 的未纳管行（如本地手工工具）
                // 可能挂有人工权限面，借清单收养会覆写 required_permission 造成降权 → 拒绝
                if (existing.providerId == null && existing.handlerType != HANDLER_TYPE_EXTERNAL_PEP) {
                    throwError(ErrorCodeEnum.VALIDATION_ERROR, "未纳管工具非外部 PEP 形态，不允许清单收养: $name")
                }
                existing.displayName = tool.displayName?.trim()?.takeIf { it.isNotEmpty() } ?: name
                existing.description = tool.description?.trim()?.takeIf { it.isNotEmpty() }
                existing.inputSchema = tool.inputSchema?.let { JacksonUtils.convertJsonStr(it) }
                existing.requiredPermission = tool.requiredPermission?.trim()?.takeIf { it.isNotEmpty() }
                existing.providerId = provider.id
                existing.localName = tool.localName?.trim()?.takeIf { it.isNotEmpty() }
                existing.outboundProviderCode = tool.outboundProviderCode?.trim()?.takeIf { it.isNotEmpty() }
                existing.category = tool.category?.trim()?.takeIf { it.isNotEmpty() }
                existing.riskLevel = mergeTighterRisk(existing.riskLevel, tool.riskLevel.trim().lowercase())
                existing.dataClassification = tool.dataClassification?.trim()?.takeIf { it.isNotEmpty() }
                existing.defaultObligations = tool.defaultObligations?.let { JacksonUtils.convertJsonStr(it) }
                existing.syncStatus = SYNC_STATUS_ACTIVE
                existing.updatedBy = RequestContext.getUserId()
                repository.updateManagedToolMetadata(existing)
                toolsUpdated++
            }
        }

        // 8. 清单消失的托管工具置 stale（status 不动；manual 归管权在租户管理员，不标）
        var toolsMarkedStale = 0L
        val updatedBy = RequestContext.getUserId()
        repository.findManagedToolsByProviderId(tenantId, provider.id!!).forEach { row ->
            val toolId = row.id ?: return@forEach
            if (row.name !in manifestToolNames && row.syncStatus != SYNC_STATUS_MANUAL) {
                repository.markToolStale(tenantId, toolId, updatedBy)
                toolsMarkedStale++
            }
        }

        // 9. 权限码幂等补齐（缺则建、已有绝不更新）；createTenantPermission 从
        //    RequestContext 取租户/空间，故先按清单 space 预置、finally 恢复
        var permissionsSynced = 0L
        val previousSpaceId = RequestContext.getSpaceId()
        RequestContext.setSpaceId(spaceId)
        try {
            req.permissions.forEach { permission ->
                val code = permission.code.trim()
                if (code.isEmpty()) return@forEach
                syncPermission(tenantId, spaceId, code, permission.name.trim(), permission.group?.trim())
                permissionsSynced++
            }
        } finally {
            RequestContext.setSpaceId(previousSpaceId)
        }

        // 10. 资源变更事件（OIDC ProtectedResourceRegistry 动态缓存失效源）
        eventPublisher.publishEvent(ToolProviderResourcesChangedEvent(tenantId))

        return ToolProviderManifestSyncResp(
            providerUuid = provider.uuid ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "工具提供方 uuid 缺失"),
            toolsCreated = toolsCreated,
            toolsUpdated = toolsUpdated,
            toolsMarkedStale = toolsMarkedStale,
            permissionsSynced = permissionsSynced,
            manifestHash = manifestHash,
        )
    }

    /**
     * 运行面工具发现目录（`GET /v1/tool-providers/discover`，UTIS v1 Task 7，spec §4.4）：
     * 仅 `status=1` 且未软删的提供方 + 启用工具数；字段面钉死为 Task 4 item
     * （code/display_name/provider_type/resource_indicator/mcp_endpoint/rest_base_url/
     * tool_count）——**绝不返回** `pep_application_id`、密文、allowed_scopes 等策略
     * 或内部字段。调用方为本租户的外部编排器/Codex/员工，租户自已验签 JWT 恢复
     * （[ToolProviderCallerGuard.requireTenantId]）。
     */
    open fun discover(tenantId: Long): ToolProviderDiscoverResp =
        ToolProviderDiscoverResp(
            repository.pageEnabledWithToolCount(tenantId).map { row ->
                ToolProviderDiscoverItem(
                    code = row.provider.code ?: "",
                    displayName = row.provider.displayName ?: "",
                    providerType = row.provider.providerType ?: "",
                    resourceIndicator = row.provider.resourceIndicator ?: "",
                    mcpEndpoint = row.provider.mcpEndpoint,
                    restBaseUrl = row.provider.restBaseUrl,
                    toolCount = row.toolCount,
                )
            },
        )

    /**
     * 组织 → 活跃成员解析（`POST /v1/tool-providers/org-members/resolve`，UTIS v1
     * Task 7，spec §4.4：无部门列业务表的 `data_scope` 行级解析入口）。
     *
     * - guard 要求 `tool_pep_policy.enabled == true`（controller 的
     *   [ToolProviderCallerGuard.requirePolicy] 已 fail-closed，此处对齐 Task 6
     *   惯例二次复验）；
     * - `org_uuids` 空 / 超 [OrgMemberResolveQuery.MAX_ORG_UUIDS] →
     *   `VALIDATION_ERROR`；
     * - 未知 / 跨租户 org uuid 静默跳过（不报错，返回并集可能为空）；
     * - 只返回**当前租户**的活跃成员（`identity_memberships.status=1 AND
     *   deleted_at IS NULL`），租户谓词钉在 org 查询本身（跨租户 org uuid 第一步
     *   即落空）——见 [OrgMemberResolveQuery]。
     */
    open fun resolveOrgMembers(
        tenantId: Long,
        callerPolicy: ToolPepPolicy,
        req: OrgMembersResolveReq,
    ): OrgMembersResolveResp {
        if (!callerPolicy.enabled) {
            throwError(ErrorCodeEnum.TOOL_PROVIDER_FORBIDDEN, "该凭证不允许组织成员解析")
        }
        if (req.orgUuids.size > OrgMemberResolveQuery.MAX_ORG_UUIDS) {
            throwError(
                ErrorCodeEnum.VALIDATION_ERROR,
                "org_uuids 单次上限 %d 个",
                OrgMemberResolveQuery.MAX_ORG_UUIDS,
            )
        }
        val orgUuids = OrgMemberResolveQuery.normalizeOrgUuids(req.orgUuids)
        if (orgUuids.isEmpty()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "org_uuids 不能为空")
        }
        return orgMemberResolveQuery.resolve(tenantId, orgUuids)
    }

    /**
     * 单个权限码幂等补齐：`pageByFilter` 关键词查（code/name contains）后**精确匹配**
     * code；已存在一律不动（清单元数据以租户管理员落库为准），缺失才
     * `createTenantPermission`（type=tool，group 归 category）。
     */
    private fun syncPermission(tenantId: Long, spaceId: Long, code: String, name: String, group: String?) {
        val page = runCatching {
            tenantPermissionService.pageByFilter(tenantId, spaceId, null, code, null, 1L, PAGE_SIZE)
        }.getOrDefault(PageResult.of(emptyList<PermissionResp>(), 0L, 1L, PAGE_SIZE))
        val exists = page.data.any { it.code == code }
        if (exists) return
        tenantPermissionService.createTenantPermission(
            PermissionCreateReq(
                code = code,
                name = name.ifBlank { code },
                type = PERMISSION_TYPE_TOOL,
                category = group ?: PERMISSION_CATEGORY_CUSTOM,
            ),
        )
    }

    /** 清单工具 → `agent_tools` 行（新增语义：EXTERNAL_PEP + active + status=1）。 */
    private fun managedToolRow(
        tenantId: Long,
        spaceId: Long,
        providerId: Long,
        tool: ManifestTool,
        name: String,
    ): ToolProviderRepository.ManagedToolRow = ToolProviderRepository.ManagedToolRow(
        id = repository.nextId(),
        uuid = UuidUtils.generateV7(),
        tenantId = tenantId,
        spaceId = spaceId,
        name = name,
        displayName = tool.displayName?.trim()?.takeIf { it.isNotEmpty() } ?: name,
        description = tool.description?.trim()?.takeIf { it.isNotEmpty() },
        inputSchema = tool.inputSchema?.let { JacksonUtils.convertJsonStr(it) },
        handlerType = HANDLER_TYPE_EXTERNAL_PEP,
        requiredPermission = tool.requiredPermission?.trim()?.takeIf { it.isNotEmpty() },
        providerId = providerId,
        localName = tool.localName?.trim()?.takeIf { it.isNotEmpty() },
        outboundProviderCode = tool.outboundProviderCode?.trim()?.takeIf { it.isNotEmpty() },
        category = tool.category?.trim()?.takeIf { it.isNotEmpty() },
        riskLevel = tool.riskLevel.trim().lowercase(),
        dataClassification = tool.dataClassification?.trim()?.takeIf { it.isNotEmpty() },
        defaultObligations = tool.defaultObligations?.let { JacksonUtils.convertJsonStr(it) },
        syncStatus = SYNC_STATUS_ACTIVE,
        status = 1,
        createdBy = RequestContext.getUserId(),
        updatedBy = RequestContext.getUserId(),
    )

    /** 清单申报负载（snake_case 键 + 保留嵌套 input_schema/default_obligations 原结构）。 */
    private fun manifestPayload(req: ToolProviderManifestReq): Map<String, Any?> = linkedMapOf(
        "schema_version" to req.schemaVersion,
        "provider_type" to req.providerType,
        "display_name" to req.displayName,
        "resource_indicator" to req.resourceIndicator,
        "mcp_endpoint" to req.mcpEndpoint,
        "rest_base_url" to req.restBaseUrl,
        "space_code" to req.spaceCode,
        "permissions" to req.permissions.map {
            linkedMapOf(
                "code" to it.code,
                "name" to it.name,
                "group" to it.group,
            )
        },
        "tools" to req.tools.map {
            linkedMapOf(
                "name" to it.name,
                "local_name" to it.localName,
                "display_name" to it.displayName,
                "description" to it.description,
                "category" to it.category,
                "risk_level" to it.riskLevel,
                "required_permission" to it.requiredPermission,
                "data_classification" to it.dataClassification,
                "outbound_provider_code" to it.outboundProviderCode,
                "input_schema" to it.inputSchema,
                "default_obligations" to it.defaultObligations,
            )
        },
    )

    companion object {
        const val HANDLER_TYPE_EXTERNAL_PEP = "EXTERNAL_PEP"
        const val SYNC_STATUS_ACTIVE = "active"
        const val SYNC_STATUS_MANUAL = "manual"
        const val SYNC_STATUS_STALE = "stale"
        const val PERMISSION_TYPE_TOOL = "tool"
        const val PERMISSION_CATEGORY_CUSTOM = "custom"
        private const val PAGE_SIZE = 50L

        /** provider_type 值域（spec §5.1，枚举固定小写，与 `ToolProviderAdminService` 一致）。 */
        val VALID_PROVIDER_TYPES = setOf("native_dual_mode", "legacy_bridge", "outbound_gateway")

        /**
         * risk_level 只严不宽的秩（与 `ProgrammaticDecisionService.WRITE_OR_HIGHER_RISKS` 同序）：
         * read < write < destructive < external_egress。
         */
        val RISK_LEVEL_RANKS = mapOf(
            "read" to 0,
            "write" to 1,
            "destructive" to 2,
            "external_egress" to 3,
        )

        /**
         * 「只严不宽」合并：取两值中秩更高者。存量值未知（秩表外，如历史
         * `approval_required`）时**保持存量值**——未知从严，绝不放宽；
         * 无存量值时落地清单值。incoming 已在同步入口做过枚举校验。
         */
        fun mergeTighterRisk(current: String?, incoming: String): String {
            val incomingRank = RISK_LEVEL_RANKS[incoming] ?: 0
            val currentRank = current?.let { RISK_LEVEL_RANKS[it] }
            return when {
                current == null -> incoming
                currentRank == null -> current
                incomingRank >= currentRank -> incoming
                else -> current
            }
        }

        /**
         * 递归排序键规范化 JSON（键序无关）后 sha256 hex。
         *
         * `ToolExecutionService.argumentsDigest` 是顶层 `toSortedMap().toString()`——
         * 对含嵌套 list/map 的清单不构成规范化 JSON（嵌套保留插入序、非 JSON 转义），
         * 故此处自实现：map 按键排序、list 保序、字符串经 Jackson JSON 转义。
         */
        fun canonicalJson(value: Any?): String = when (value) {
            null -> "null"
            is Map<*, *> -> value.entries
                .map { it.key.toString() to canonicalJson(it.value) }
                .sortedBy { it.first }
                .joinToString(",", "{", "}") { (key, json) ->
                    "${jsonEscape(key)}:$json"
                }
            is Collection<*> -> value.joinToString(",", "[", "]") { canonicalJson(it) }
            is Array<*> -> value.joinToString(",", "[", "]") { canonicalJson(it) }
            is String -> jsonEscape(value)
            else -> JacksonUtils.convertJsonStr(value) ?: "null"
        }

        /** JSON 字符串字面量转义（Jackson 序列化；convertJsonStr 平台可空，兜底空串字面量）。 */
        private fun jsonEscape(value: String): String =
            JacksonUtils.convertJsonStr(value) ?: "\"\""

        fun canonicalJsonSha256(payload: Map<String, Any?>): String =
            MessageDigest.getInstance("SHA-256")
                .digest(canonicalJson(payload).toByteArray(StandardCharsets.UTF_8))
                .joinToString("") { "%02x".format(it) }
    }
}
