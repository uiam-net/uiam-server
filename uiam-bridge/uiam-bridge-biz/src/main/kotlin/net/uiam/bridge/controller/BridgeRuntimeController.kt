package net.uiam.bridge.controller

import io.swagger.v3.oas.annotations.Operation
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestHeader
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.bridge.domain.req.BridgeProxyInvokeReq
import net.uiam.bridge.domain.req.BridgeSyncBatchReq
import net.uiam.bridge.domain.req.BridgeSyncTaskCompleteReq
import net.uiam.bridge.domain.req.BridgeSyncTaskCreateReq
import net.uiam.bridge.domain.req.BridgeSubjectResolveReq
import net.uiam.bridge.domain.req.BridgeWritebackAckReq
import net.uiam.bridge.domain.resp.BridgeManifestResp
import net.uiam.bridge.domain.resp.BridgeProxyInvokeResp
import net.uiam.bridge.domain.resp.BridgeSyncBatchResp
import net.uiam.bridge.domain.resp.BridgeSubjectResolveResp
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.domain.resp.BridgeWritebackAckResp
import net.uiam.bridge.proxy.BridgeProxyInvokeService
import net.uiam.bridge.security.BridgeSourceGuard
import net.uiam.bridge.service.BridgeSubjectResolveService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.sync.BridgeSyncService
import net.uiam.bridge.writeback.BridgeWritebackAckService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import java.time.OffsetDateTime
import tools.jackson.databind.json.JsonMapper

/**
 * Sidecar 运行面 Controller（legacy ERP sidecar bridge，`/v1/bridge/sources/{sourceUuid}`）
 *
 * 机器面（Sidecar M2M JWT 专属），非企业租户管理面：不挂 `@RequiresPermission`
 * （`/v1` 前缀不受企业侧权限码守卫约束），鉴权走 [BridgeSourceGuard] fail-closed
 * 强绑定守卫——每个方法第一行 `guard.requireBound(sourceUuid)`，凭证与源不匹配一律 403。
 *
 * 例外：`/proxy-invoke`（Task 11 云端代理调用）的调用方是租户主体自身（人类/数字员工
 * JWT），**不**过 [BridgeSourceGuard]——门禁（源存在/租户相等/sidecar 凭证拒收）与
 * PDP 裁决在 [BridgeProxyInvokeService] 内完成，sidecar 凭证在那里被显式拒收。
 *
 * `/sync-batches`（Task 6 已接入同步引擎）、`/writeback-events/{uuid}/ack`（Task 10
 * 回写回执）、`/tunnel`、`/proxy-invoke`（Task 7 与 11）在同一路由下扩展。
 *
 * @author UIAM Team
 */
@Tag(name = "Sidecar 运行面", description = "ERP Sidecar M2M 专属通道（manifest / 同步批次 / resolve-subject / 同步任务）")
@RestController
@RequestMapping("/v1/bridge/sources/{sourceUuid}")
open class BridgeRuntimeController(
    private val guard: BridgeSourceGuard,
    private val syncTaskService: IBridgeSyncTaskService,
    private val subjectResolveService: BridgeSubjectResolveService,
    private val syncService: BridgeSyncService,
    private val writebackAckService: BridgeWritebackAckService,
    private val proxyInvokeService: BridgeProxyInvokeService,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
) {

    @Operation(summary = "Sidecar 启动清单", description = "主权模式、功能开关与增量游标基线（Sidecar 连通后拉取一次）")
    @GetMapping("/manifest")
    open fun manifest(@PathVariable("sourceUuid") sourceUuid: String): BridgeManifestResp {
        val source = guard.requireBound(sourceUuid)
        // tenant_code 以源行的租户为准（非请求上下文）：Sidecar 时钟/租户钉死基线
        val tenantCode = source.tenantId
            ?.let { tenantRepository.findTenantById(it)?.code }
            ?: throwError(ErrorCodeEnum.TENANT_NOT_FOUND, "身份源所属租户不存在: ${source.tenantId}")
        return BridgeManifestResp(
            sourceUuid = source.uuid ?: sourceUuid,
            tenantCode = tenantCode,
            spaceUuid = source.spaceId?.let { spaceRepository.findSpaceById(it)?.uuid },
            sovereigntyMode = source.sovereigntyMode,
            passThroughAuthEnabled = source.passThroughAuthEnabled,
            writebackEnabled = source.writebackEnabled,
            syncCursors = parseSyncCursors(source.syncCursors),
            serverTime = OffsetDateTime.now(),
        )
    }

    @Operation(summary = "Sidecar 创建拉取任务", description = "只接受 scheduled/startup（manual 由管理端触发）")
    @PostMapping("/sync-tasks")
    @ResponseStatus(HttpStatus.CREATED)
    open fun createSyncTask(
        @PathVariable("sourceUuid") sourceUuid: String,
        @Valid @RequestBody req: BridgeSyncTaskCreateReq,
    ): BridgeSyncTaskResp {
        val source = guard.requireBound(sourceUuid)
        return syncTaskService.createFromSidecar(source, req.triggerType)
    }

    @Operation(summary = "Sidecar 同步任务完结回执", description = "终态（succeeded/partial_failed/failed）+ 分实体族统计")
    @PostMapping("/sync-tasks/{taskUuid}/complete")
    open fun completeSyncTask(
        @PathVariable("sourceUuid") sourceUuid: String,
        @PathVariable("taskUuid") taskUuid: String,
        @Valid @RequestBody req: BridgeSyncTaskCompleteReq,
    ): BridgeSyncTaskResp {
        val source = guard.requireBound(sourceUuid)
        return syncTaskService.complete(source, taskUuid, req)
    }

    @Operation(summary = "Sidecar 推送同步批次", description = "幂等落库一批实体（org/user/role/permission/role_assignment），返回逐条计数与失败明细")
    @PostMapping("/sync-batches")
    open fun applySyncBatch(
        @PathVariable("sourceUuid") sourceUuid: String,
        @Valid @RequestBody req: BridgeSyncBatchReq,
    ): BridgeSyncBatchResp {
        val source = guard.requireBound(sourceUuid)
        return syncService.applyBatch(source, req)
    }

    @Operation(summary = "主体反映射", description = "membership uuid → ERP external id / 组织外部 id 集合（Agent PDP 用）")
    @PostMapping("/resolve-subject")
    open fun resolveSubject(
        @PathVariable("sourceUuid") sourceUuid: String,
        @Valid @RequestBody req: BridgeSubjectResolveReq,
    ): BridgeSubjectResolveResp {
        val source = guard.requireBound(sourceUuid)
        return subjectResolveService.resolve(source, req)
    }

    @Operation(summary = "回写事件回执", description = "adapter 执行回写后的回执：applied=true 置 delivered，false 退避重排；终态事件幂等回显")
    @PostMapping("/writeback-events/{eventUuid}/ack")
    open fun ackWritebackEvent(
        @PathVariable("sourceUuid") sourceUuid: String,
        @PathVariable("eventUuid") eventUuid: String,
        @Valid @RequestBody req: BridgeWritebackAckReq,
    ): BridgeWritebackAckResp {
        val source = guard.requireBound(sourceUuid)
        return writebackAckService.ack(source, eventUuid, req)
    }

    @Operation(
        summary = "云端代理调用",
        description = "租户主体（人类/数字员工 JWT，非 sidecar 凭证）发起的 ERP 受控调用：" +
            "PDP 裁决 → 主体反映射 → erp.proxy_invoke 隧道中继；fail-closed，任何一步不通过都不到 adapter",
    )
    @PostMapping("/proxy-invoke")
    open fun proxyInvoke(
        @PathVariable("sourceUuid") sourceUuid: String,
        @Valid @RequestBody req: BridgeProxyInvokeReq,
        @RequestHeader(name = "X-Uiam-Mandate-Token", required = false) mandateTokenHeader: String?,
    ): BridgeProxyInvokeResp {
        return proxyInvokeService.invoke(sourceUuid, req, mandateTokenHeader)
    }

    // ========== private ==========

    /** sync_cursors JSON 列解析：宽松解析；null/坏 JSON 回空 map（首次全量语义由空 map 表达）。 */
    private fun parseSyncCursors(raw: String?): Map<String, String> = raw?.let { value ->
        runCatching {
            @Suppress("UNCHECKED_CAST")
            val parsed = JSON_MAPPER.readValue(value, Map::class.java) as Map<String, Any?>
            parsed.mapValues { (_, v) -> v?.toString() ?: "" }
        }.getOrNull()
    } ?: emptyMap()

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()
    }
}
