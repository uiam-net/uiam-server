package net.uiam.bridge.controller

import io.swagger.v3.oas.annotations.Operation
import org.springframework.transaction.annotation.Transactional
import io.swagger.v3.oas.annotations.tags.Tag
import jakarta.validation.Valid
import org.springframework.http.HttpStatus
import org.springframework.web.bind.annotation.DeleteMapping
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.PutMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.ResponseStatus
import org.springframework.web.bind.annotation.RestController
import net.uiam.audit.annotation.Audited
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.authz.annotation.RequiresPermission
import net.uiam.bridge.domain.req.BridgeClaimReq
import net.uiam.bridge.domain.req.SovereigntyTransitionReq
import net.uiam.bridge.domain.resp.BridgeClaimResp
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.domain.resp.IdentitySourceRotateSecretResp
import net.uiam.bridge.service.IBridgeSourceLifecycleService
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.bridge.service.IdentitySourceRespAssembler
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.domain.req.IdentitySourceCreateReq
import net.uiam.core.domain.req.IdentitySourceUpdateReq
import net.uiam.core.domain.resp.IdentitySourceResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.service.identity.IIdentitySourceService
import tech.zhenbei.unilibs.jooq.extension.PageRequests
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.OffsetDateTime

/**
 * ERP Sidecar 身份源管理 Controller（legacy ERP sidecar bridge 管理面，企业租户 /admv1）
 *
 * 非 `erp_sidecar` 类型的创建/更新/删除原样委托既有
 * [IIdentitySourceService]；sidecar 源的生命周期动作（供给/轮换/主权/接管/删除）
 * 走 [IBridgeSourceLifecycleService]；同步任务（手动触发/历史查询）
 * 走 [IBridgeSyncTaskService]（手动触发只落 pending 任务行，
 * 隧道唤醒由后续任务接线）。
 *
 * @author UIAM Team
 */
@Tag(name = "身份源桥接管理", description = "ERP Sidecar 身份源生命周期（供给/轮换/主权/接管/删除/同步任务）")
@RestController
@RequestMapping("/admv1/identity-sources")
open class AdminIdentitySourceController(
    private val lifecycleService: IBridgeSourceLifecycleService,
    private val identitySourceService: IIdentitySourceService,
    private val identitySourceRepository: IdentitySourceRepository,
    private val assembler: IdentitySourceRespAssembler,
    private val syncTaskService: IBridgeSyncTaskService,
) {

    @Operation(summary = "查询身份源列表（分页）", description = "标准参数：q(关键词)/filter(RSQL)/sort/page/size")
    @GetMapping
    @RequiresPermission(value = ["tenant:identity_source:list"])
    open fun list(
        @RequestParam(required = false) q: String?,
        @RequestParam(required = false) filter: String?,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
    ): PageResult<IdentitySourceResp> {
        val tenantId = RequestContext.requireTenantId()
        val extra = listOfNotNull(
            net.uiam.core.search.IdentitySourceRsqlFilterAdapter.parse(filter),
            net.uiam.core.search.IdentitySourceRsqlFilterAdapter.keyword(q),
        ).reduceOrNull { acc, next -> acc.and(next) }
        val pageResult = identitySourceRepository.pageIdentitySourcesByFilter(
            tenantId = tenantId,
            extraCondition = extra,
            orderBy = net.uiam.core.search.IdentitySourceRsqlFilterAdapter.sort(sort),
            pageNum = PageRequests.clampPage(page),
            pageSize = PageRequests.clampSize(size),
        )
        return PageResult.of(
            assembler.toRespList(pageResult.data),
            pageResult.pagination.total,
            pageResult.pagination.page,
            pageResult.pagination.size,
        )
    }

    @Operation(summary = "查询身份源详情")
    @GetMapping("/{uuid}")
    @RequiresPermission(value = ["tenant:identity_source:list"])
    open fun get(@PathVariable("uuid") uuid: String): IdentitySourceResp {
        val entity = identitySourceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $uuid")
        return assembler.toResp(entity)
    }

    @Operation(summary = "创建身份源", description = "ERP Sidecar 和 SCIM 来源绑定专用 M2M 应用并一次性返回凭据")
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @RequiresPermission(value = ["tenant:identity_source:manage"])
    open fun create(@Valid @RequestBody req: IdentitySourceCreateReq): IdentitySourceResp {
        val tenantId = RequestContext.requireTenantId()
        return if (IdentitySourceRepository.hasBoundProvisioningClient(req.type)) {
            lifecycleService.createSidecarSource(tenantId, req)
        } else {
            identitySourceService.create(tenantId, req)
        }
    }

    @Operation(summary = "更新身份源", description = "erp_sidecar 源支持透传/回写开关（erp_master 下开回写被拒绝）；其余类型走既有更新链路")
    @PutMapping("/{uuid}")
    @RequiresPermission(value = ["tenant:identity_source:manage"])
    @Transactional
    open fun update(
        @PathVariable("uuid") uuid: String,
        @Valid @RequestBody req: IdentitySourceUpdateReq,
    ): IdentitySourceResp {
        val source = identitySourceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $uuid")
        if (!IdentitySourceRepository.hasBoundProvisioningClient(source.type)) {
            return identitySourceService.update(uuid, req)
        }
        val entity = if (source.type == IdentitySourceRepository.SOURCE_TYPE_SCIM) {
            val sourceId = source.id ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: $uuid")
            val tenantId = RequestContext.requireTenantId()
            identitySourceRepository.lockForProvisioning(sourceId, tenantId)
                ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $uuid")
        } else source
        return updateSidecarSource(entity, req)
    }

    /** sidecar 源更新：共享字段全量走仓储 update，桥接开关走定点 updateBridgeFlags。 */
    private fun updateSidecarSource(entity: IdentitySourceEntity, req: IdentitySourceUpdateReq): IdentitySourceResp {
        if (entity.type == IdentitySourceRepository.SOURCE_TYPE_SCIM &&
            (req.passThroughAuthEnabled == true || req.writebackEnabled == true)
        ) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "SCIM 入站来源不支持回源验密或 ERP 回写")
        }
        val sourceId = entity.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: ${entity.uuid}")
        if (req.writebackEnabled == true && entity.sovereigntyMode == SovereigntyMode.ERP_MASTER) {
            throwError(
                ErrorCodeEnum.SOVEREIGNTY_TRANSITION_INVALID,
                "主权在 ERP 源（erp_master）时不能启用回写，请先切换到 hybrid/uiam_master",
            )
        }
        req.name?.let { entity.name = it }
        req.config?.let { entity.config = it }
        req.status?.let { entity.status = it }
        req.syncEnabled?.let { entity.syncEnabled = it }
        entity.updatedAt = OffsetDateTime.now()
        identitySourceRepository.update(entity)
        identitySourceRepository.updateBridgeFlags(sourceId, null, req.passThroughAuthEnabled, req.writebackEnabled)
        return assembler.toResp(identitySourceRepository.findById(sourceId) ?: entity)
    }

    @Operation(summary = "删除身份源", description = "有同步绑定的 ERP Sidecar 或 SCIM 来源不能删除；删除时停用专用 M2M 应用")
    @DeleteMapping("/{uuid}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @RequiresPermission(value = ["tenant:identity_source:manage"])
    open fun delete(@PathVariable("uuid") uuid: String) {
        val entity = identitySourceRepository.findByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $uuid")
        if (IdentitySourceRepository.hasBoundProvisioningClient(entity.type)) {
            lifecycleService.deleteSource(uuid)
        } else {
            identitySourceService.delete(uuid)
        }
    }

    @Operation(summary = "轮换来源接入密钥", description = "双密钥重叠轮换，新明文仅本次返回")
    @PostMapping("/{uuid}/rotate-secret")
    @RequiresPermission(value = ["tenant:identity_source:rotate_secret"])
    open fun rotateSecret(@PathVariable("uuid") uuid: String): IdentitySourceRotateSecretResp {
        return lifecycleService.rotateSecret(uuid)
    }

    @Operation(summary = "主权模式切换", description = "三阶段主权状态机（erp_master/hybrid/uiam_master），进入 uiam_master 解锁全部绑定")
    @PostMapping("/{uuid}/sovereignty-transition")
    @RequiresPermission(value = ["tenant:identity_source:sovereignty"])
    @Audited(
        type = AuditTypeEnum.SECURITY,
        action = AuditActionEnum.CONFIG_CHANGE,
        module = "身份源",
        riskLevel = RiskLevelEnum.HIGH,
        recordBody = false,
    )
    open fun transitionSovereignty(
        @PathVariable("uuid") uuid: String,
        @Valid @RequestBody req: SovereigntyTransitionReq,
    ): IdentitySourceResp {
        return lifecycleService.transitionSovereignty(uuid, req)
    }

    @Operation(summary = "实体接管", description = "hybrid 阶段把绑定从源端托管切换为 UIAM 本地可写（claim_all 或按 uuids）")
    @PostMapping("/{uuid}/claim")
    @RequiresPermission(value = ["tenant:identity_source:sovereignty"])
    open fun claim(
        @PathVariable("uuid") uuid: String,
        @Valid @RequestBody req: BridgeClaimReq,
    ): BridgeClaimResp {
        return lifecycleService.claim(uuid, req)
    }

    @Operation(summary = "手动触发同步任务", description = "落 pending 任务行（先收割超时 pending）；隧道唤醒由 Sidecar 通道接线")
    @PostMapping("/{uuid}/sync-tasks")
    @ResponseStatus(HttpStatus.CREATED)
    @RequiresPermission(value = ["tenant:identity_source:sync"])
    open fun createSyncTask(@PathVariable("uuid") uuid: String): BridgeSyncTaskResp {
        return syncTaskService.createManual(uuid)
    }

    @Operation(summary = "查询同步任务列表（分页）", description = "标准参数：sort/page/size")
    @GetMapping("/{uuid}/sync-tasks")
    @RequiresPermission(value = ["tenant:identity_source:list"])
    open fun listSyncTasks(
        @PathVariable("uuid") uuid: String,
        @RequestParam(required = false) sort: String?,
        @RequestParam(required = false) page: Long?,
        @RequestParam(required = false) size: Long?,
    ): PageResult<BridgeSyncTaskResp> {
        return syncTaskService.pageBySource(uuid, sort, PageRequests.clampPage(page), PageRequests.clampSize(size))
    }

    @Operation(summary = "查询同步任务详情")
    @GetMapping("/{uuid}/sync-tasks/{taskUuid}")
    @RequiresPermission(value = ["tenant:identity_source:list"])
    open fun getSyncTask(
        @PathVariable("uuid") uuid: String,
        @PathVariable("taskUuid") taskUuid: String,
    ): BridgeSyncTaskResp {
        return syncTaskService.get(uuid, taskUuid)
    }
}
