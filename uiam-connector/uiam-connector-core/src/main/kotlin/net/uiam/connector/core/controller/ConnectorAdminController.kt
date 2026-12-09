package net.uiam.connector.core.controller

import tech.zhenbei.unilibs.rest.pagination.toPageAll
import net.uiam.connector.core.api.ConnectorType
import net.uiam.connector.core.domain.resp.ConfigFieldDef
import net.uiam.connector.core.domain.resp.ConnectorTypeDetail
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.search.ConnectorConfigRsqlFilterAdapter
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.authz.annotation.RequiresPermission
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.web.bind.annotation.*

/**
 * Connector 管理 API
 *
 * 提供 Connector 配置的管理接口（管理员使用）。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
@Tag(name = "Connector Admin", description = "Connector 管理 API")
@RestController
@RequestMapping("/admv1/connectors")
open class ConnectorAdminController {

    @Autowired
    lateinit var configService: ConnectorConfigService

    @Autowired
    lateinit var tenantService: ITenantBaseService

    @Autowired
    lateinit var spaceService: ISpaceService

    @Autowired
    lateinit var socialBindingAdminService: net.uiam.connector.core.service.SocialBindingAdminService

    @Operation(
        summary = "批量绑定社交身份",
        description = "迁移期通道（integration-scenarios 016）：externalId ↔ membership 批量预绑定。" +
            "逐条幂等：已绑同人 EXISTED、换绑 REBOUND（解旧绑新）、冲突/成员不存在 FAILED（不影响其余条目）"
    )
    @PostMapping("/{connectorType}/bindings/batch")
    @RequiresPermission(value = ["tenant:connector:create"])
    open fun batchBind(
        @PathVariable("connectorType") connectorType: String,
        @RequestBody request: BatchBindReq
    ): net.uiam.core.domain.resp.BatchResultResp {
        val tenantId = net.uiam.core.context.RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.TENANT_CONTEXT_REQUIRED, "租户上下文缺失")
        val results = socialBindingAdminService.batchBind(tenantId, connectorType, request.items)
        // R3 §1.1：逐条结果 → BatchResultResp（succeeded=绑定成功条目，failed=FAILED 下标明细）
        val failed = results.mapIndexedNotNull { index, r ->
            if (r.status == "FAILED") net.uiam.core.domain.resp.BatchResultResp.Failure(
                index = index,
                code = net.uiam.core.domain.enums.ErrorCodeEnum.VALIDATION_ERROR.code,
                msg = r.reason ?: "binding failed"
            ) else null
        }
        return net.uiam.core.domain.resp.BatchResultResp(
            succeeded = results.filter { it.status != "FAILED" },
            failed = failed
        )
    }

    data class BatchBindReq(
        val items: List<net.uiam.connector.core.service.SocialBindingAdminService.BatchItem>
    )

    @Operation(summary = "列出所有可用 connector 类型")
    @GetMapping("/types")
    open fun listTypes(): PageResult<ConnectorTypeDetail> =
        ConnectorType.entries.map { type ->
            ConnectorTypeDetail(
                code = type.code,
                displayName = type.displayName,
                description = type.description,
                icon = type.icon,
                configFields = getConfigFields(type),
            )
        }.toPageAll()

    @Operation(
        summary = "获取空间的 connector 配置列表（分页）",
        description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size；" +
            "space_id 为空间作用域基线（路径解析语义），不是 filter selector"
    )
    @GetMapping
    open fun listConfigs(
        @RequestParam("space_id") spaceId: String,
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(value = "page", defaultValue = "1") page: Long,
        @RequestParam(value = "size", defaultValue = "20") size: Long,
    ): PageResult<Map<String, Any?>> {
        val internalSpaceId = resolveSpaceInternalId(spaceId)
        val extra = listOfNotNull(
            ConnectorConfigRsqlFilterAdapter.parse(filter),
            ConnectorConfigRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        val result = configService.listPageByFilter(
            spaceId = internalSpaceId,
            extraCondition = extra,
            orderBy = ConnectorConfigRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size)
        )
        return PageResult.of(
            result.data.map { it.toMap() },
            result.pagination.total,
            result.pagination.page,
            result.pagination.size,
        )
    }

    @Operation(summary = "创建/更新 connector 配置")
    @PutMapping("/{spaceId}/{type}")
    @RequiresPermission(value = ["tenant:connector:update"])
    open fun saveConfig(
        @PathVariable spaceId: String,
        @PathVariable("type") type: String,
        @RequestBody body: Map<String, Any?>,
    ): Map<String, Any> {
        val internalSpaceId = resolveSpaceInternalId(spaceId)
        configService.saveConfig(
            internalSpaceId, type,
            body["name"] as? String,
            body["config"] as? String,
            body["enabled"] as? Boolean ?: false,
            resolveLongValue(body["userId"], "userId"),
            tenantId = resolveTenantInternalId(body["tenantId"]),
        )
        return mapOf("saved" to true)
    }

    @Operation(summary = "删除 connector 配置")
    @DeleteMapping("/{spaceId}/{type}")
    @RequiresPermission(value = ["tenant:connector:delete"])
    open fun deleteConfig(
        @PathVariable spaceId: String,
        @PathVariable("type") type: String,
    ): Map<String, Any> {
        configService.deleteConfig(resolveSpaceInternalId(spaceId), type)
        return mapOf("deleted" to true)
    }

    private fun getConfigFields(type: ConnectorType): List<ConfigFieldDef> = when (type) {
        ConnectorType.WECOM -> listOf(
            ConfigFieldDef("corpId", "Corp ID", "text", true, "ww1234567890"),
            ConfigFieldDef("agentId", "Agent ID", "text", true, "1000002"),
            ConfigFieldDef("secret", "Secret", "password", true),
        )
        ConnectorType.WEOA -> listOf(
            ConfigFieldDef("appId", "App ID", "text", true, "wx1234567890"),
            ConfigFieldDef("appSecret", "App Secret", "password", true),
        )
        ConnectorType.WEOPEN -> listOf(
            ConfigFieldDef("appId", "App ID", "text", true, "wx1234567890"),
            ConfigFieldDef("appSecret", "App Secret", "password", true),
        )
        ConnectorType.WEAPP -> listOf(
            ConfigFieldDef("appId", "App ID", "text", true, "wx1234567890"),
            ConfigFieldDef("appSecret", "App Secret", "password", true),
            ConfigFieldDef("originalId", "原始 ID", "text", false, "gh_xxx"),
        )
        ConnectorType.GITHUB -> listOf(
            ConfigFieldDef("clientId", "Client ID", "text", true, "Iv1.xxxxxxxx"),
            ConfigFieldDef("clientSecret", "Client Secret", "password", true),
        )
        ConnectorType.GOOGLE -> listOf(
            ConfigFieldDef("clientId", "Client ID", "text", true, "xxxxx.apps.googleusercontent.com"),
            ConfigFieldDef("clientSecret", "Client Secret", "password", true),
        )
        else -> emptyList()
    }

    private fun ConnectorConfigEntity.toMap() = mapOf<String, Any?>(
        "id" to uuid,
        "tenantId" to tenantId?.let { tenantService.getById(it)?.id },
        "spaceId" to spaceId?.let { spaceService.getById(it)?.id },
        "connectorType" to connectorType,
        "name" to name,
        "config" to config,
        "enabled" to enabled,
        "createdAt" to createdAt?.toString(),
        "updatedAt" to updatedAt?.toString(),
    )

    /** 空间只按 uuid 解析（UUID-only 外部契约）：查不到即 404，与用户侧 ConnectorController 同码；不再回退成雪花 id */
    private fun resolveSpaceInternalId(spaceId: String): Long {
        return spaceService.getByUuid(spaceId)?.internalId
            ?: throwError(ErrorCodeEnum.SPACE_NOT_FOUND, "空间不存在")
    }

    private fun resolveTenantInternalId(tenantId: Any?): Long? {
        return when (tenantId) {
            null -> null
            is Number -> tenantId.toLong()
            is String -> tenantService.getByUuid(tenantId)?.internalId
                ?: tenantId.toLongOrNull()
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID: $tenantId")
            else -> throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的租户ID类型: ${tenantId::class.simpleName}")
        }
    }

    private fun resolveLongValue(value: Any?, fieldName: String): Long? {
        return when (value) {
            null -> null
            is Number -> value.toLong()
            is String -> value.toLongOrNull()
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的$fieldName: $value")
            else -> throwError(ErrorCodeEnum.INVALID_PARAMETER, "无效的$fieldName 类型: ${value::class.simpleName}")
        }
    }
}
