package net.uiam.bridge.service

import org.jooq.Field
import org.jooq.SortField
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import org.springframework.transaction.support.TransactionSynchronization
import org.springframework.transaction.support.TransactionSynchronizationManager
import net.uiam.bridge.domain.enums.BridgeSyncTaskStatus
import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.domain.req.BridgeSyncTaskCompleteReq
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.bridge.sync.BridgeSyncTaskCreatedEvent
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.entity.IdentitySourceSyncTaskEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import net.uiam.core.repository.IdentitySourceSyncTaskRepository
import net.uiam.core.repository.MembershipRepository
import tech.zhenbei.unilibs.jooq.rsql.rsqlSortFields
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.db.tables.IdentitySourceSyncTasks.IDENTITY_SOURCE_SYNC_TASKS
import java.time.Duration
import java.time.OffsetDateTime
import tools.jackson.databind.json.JsonMapper

/**
 * 同步任务服务实现（legacy ERP sidecar bridge）。
 *
 * - [createManual]：管理端手动触发——先 [expireStale] 收割超时 pending（默认 15 分钟），
 *   再落 `pending`/`manual` 任务行；提交后发布 [BridgeSyncTaskCreatedEvent] 隧道唤醒
 *   （sync.trigger_pull，由 BridgeTunnelWakeUp 消费）；
 * - [createFromSidecar]：Sidecar 领取通道创建，只接受 `scheduled`/`startup`（manual 由管理端内部指定）；
 * - [attachBatch]：Sidecar 首个批次挂任务，`pending → running`（started_at = now）；
 *   uuid 缺失/未知/越源/非 pending 一律容错 no-op（批次落库不因任务簿记失败而中断）；
 * - [complete]：Sidecar 终态回执——只接受终态（succeeded/partial_failed/failed），
 *   stats 按实体族合并计数（同族累加），error_summary 截断 1000 字符，finished_at 盖写；
 * - [expireStale]：超时未领取的 pending 收割为 `failed` + `tunnel_offline`；
 * - [get]/[pageBySource]：任务归属校验（越源 → resource_not_found）。
 *
 * @author UIAM Team
 */
@Service
open class BridgeSyncTaskService(
    private val identitySourceRepository: IdentitySourceRepository,
    private val syncTaskRepository: IdentitySourceSyncTaskRepository,
    private val membershipRepository: MembershipRepository,
    private val eventPublisher: ApplicationEventPublisher,
) : IBridgeSyncTaskService {

    // ================================ create ================================

    @Transactional
    override fun createManual(sourceUuid: String): BridgeSyncTaskResp {
        val source = requireSidecarSource(sourceUuid)
        val sourceId = source.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: $sourceUuid")
        // 先收割超时 pending，避免新任务创建后同源旧任务悬挂为假 pending
        expireStale(sourceId)
        val triggerCode = BridgeSyncTriggerType.MANUAL.code
        val resp = toResp(insertTask(source, triggerCode, createdBy = RequestContext.getUserId()))
        publishWakeUpAfterCommit(sourceUuid, resp.uuid, triggerCode)
        return resp
    }

    @Transactional
    override fun createFromSidecar(source: IdentitySourceEntity, trigger: BridgeSyncTriggerType): BridgeSyncTaskResp {
        if (trigger == BridgeSyncTriggerType.MANUAL) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, VALIDATION_MESSAGE_MANUAL_TRIGGER)
        }
        return toResp(insertTask(source, trigger.code, createdBy = null))
    }

    // ================================ attachBatch ================================

    override fun attachBatch(source: IdentitySourceEntity, taskUuid: String?) {
        // 无任务语义 / 未知 uuid / 越源：容错 no-op（批次落库优先于任务簿记）
        if (taskUuid.isNullOrBlank()) return
        val task = syncTaskRepository.findByUuid(taskUuid) ?: return
        val taskId = task.id ?: return
        if (task.sourceId != source.id) return
        // 只推 pending；running 幂等重放与终态一律不动
        if (task.status != IdentitySourceSyncTaskRepository.STATUS_PENDING) return
        syncTaskRepository.updateStatus(taskId, BridgeSyncTaskStatus.RUNNING.code, OffsetDateTime.now(), null)
    }

    override fun mergeCounts(source: IdentitySourceEntity, taskUuid: String?, entityType: BridgeEntityType, counts: Map<String, Int>) {
        // 容错语义同 attachBatch：uuid 缺失/未知/越源/非 running 任务一律 no-op
        if (taskUuid.isNullOrBlank()) return
        val task = syncTaskRepository.findByUuid(taskUuid) ?: return
        val taskId = task.id ?: return
        if (task.sourceId != source.id) return
        if (task.status != BridgeSyncTaskStatus.RUNNING.code) return
        syncTaskRepository.updateStats(taskId, mergeStats(task.statsJson, mapOf(entityType.code to counts)))
    }

    // ================================ complete ================================

    @Transactional
    override fun complete(source: IdentitySourceEntity, taskUuid: String, req: BridgeSyncTaskCompleteReq): BridgeSyncTaskResp {
        val task = requireTaskOfSource(source, taskUuid)
        if (req.status == BridgeSyncTaskStatus.PENDING || req.status == BridgeSyncTaskStatus.RUNNING) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, ERROR_MESSAGE_NON_TERMINAL)
        }
        val taskId = requireNotNull(task.id)
        val finishedAt = OffsetDateTime.now()
        val truncatedError = req.errorSummary?.take(ERROR_SUMMARY_MAX_LENGTH)
        val mergedStats = mergeStats(task.statsJson, req.stats)

        // started_at 传 null：保留 running 阶段的开始时间（仓储定点盖写语义）
        syncTaskRepository.updateStatus(taskId, req.status.code, null, finishedAt)
        syncTaskRepository.updateStats(taskId, mergedStats)
        syncTaskRepository.updateError(taskId, truncatedError)

        return toResp(
            task.copy(
                status = req.status.code,
                statsJson = mergedStats,
                errorSummary = truncatedError,
                finishedAt = finishedAt,
                updatedAt = finishedAt,
            ),
        )
    }

    // ================================ query ================================

    override fun get(sourceUuid: String, taskUuid: String): BridgeSyncTaskResp {
        val source = requireSidecarSource(sourceUuid)
        return toResp(requireTaskOfSource(source, taskUuid))
    }

    override fun pageBySource(sourceUuid: String, sort: String?, page: Long, size: Long): PageResult<BridgeSyncTaskResp> {
        val source = requireSidecarSource(sourceUuid)
        val pageResult = syncTaskRepository.pageBySource(
            requireNotNull(source.id),
            sortFields(sort),
            page,
            size,
        )
        return PageResult.of(
            pageResult.data.map(::toResp),
            pageResult.pagination.total,
            pageResult.pagination.page,
            pageResult.pagination.size,
        )
    }

    // ================================ expireStale ================================

    override fun expireStale(sourceId: Long, olderThan: Duration) {
        val stale = syncTaskRepository.findPending(sourceId, OffsetDateTime.now().minus(olderThan))
        stale.forEach { task ->
            val taskId = task.id ?: return@forEach
            syncTaskRepository.updateStatus(taskId, BridgeSyncTaskStatus.FAILED.code, null, OffsetDateTime.now())
            syncTaskRepository.updateError(taskId, STALE_ERROR_SUMMARY)
        }
    }

    // ================================ private ================================

    /** 加载并校验为 sidecar 源（未知 uuid → 404 identity_source_not_found；非 sidecar → 400）。 */
    private fun requireSidecarSource(sourceUuid: String): IdentitySourceEntity {
        val entity = identitySourceRepository.findByUuid(sourceUuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_SOURCE_NOT_FOUND, "身份源不存在: $sourceUuid")
        if (entity.type != IdentitySourceRepository.SOURCE_TYPE_SIDECAR) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "该操作仅支持 ERP Sidecar 身份源（当前类型: ${entity.type}）")
        }
        if (entity.id == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: $sourceUuid")
        }
        return entity
    }

    /** 任务归属校验：未知 uuid 或不属于该源 → 404 resource_not_found（不泄露他源任务存在性）。 */
    private fun requireTaskOfSource(source: IdentitySourceEntity, taskUuid: String): IdentitySourceSyncTaskEntity {
        val task = syncTaskRepository.findByUuid(taskUuid)
        if (task == null || task.sourceId != source.id) {
            throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "同步任务不存在: $taskUuid")
        }
        return task
    }

    private fun insertTask(source: IdentitySourceEntity, triggerCode: String, createdBy: Long?): IdentitySourceSyncTaskEntity {
        val entity = IdentitySourceSyncTaskEntity(
            tenantId = source.tenantId,
            sourceId = source.id,
            triggerType = triggerCode,
            status = IdentitySourceSyncTaskRepository.STATUS_PENDING,
            createdBy = createdBy,
        )
        syncTaskRepository.insert(entity)
        return entity
    }

    /**
     * 隧道唤醒事件（Task 7）：事务提交后发布，Sidecar 永远收不到未提交的 sync_task_uuid
     * （唤醒逻辑见 `net.uiam.bridge.sync.BridgeTunnelWakeUp`——本服务只发布事件，
     * 不直接引用 wake-up，避免与其依赖 IBridgeSyncTaskService 形成构造环）。
     * 无激活事务同步时（单元测试/脚本路径）直接发布。
     */
    private fun publishWakeUpAfterCommit(sourceUuid: String, taskUuid: String?, triggerCode: String) {
        if (taskUuid.isNullOrBlank()) return
        val event = BridgeSyncTaskCreatedEvent(sourceUuid, taskUuid, triggerCode)
        if (TransactionSynchronizationManager.isSynchronizationActive()) {
            TransactionSynchronizationManager.registerSynchronization(object : TransactionSynchronization {
                override fun afterCommit() {
                    eventPublisher.publishEvent(event)
                }
            })
        } else {
            eventPublisher.publishEvent(event)
        }
    }

    private fun toResp(entity: IdentitySourceSyncTaskEntity): BridgeSyncTaskResp = BridgeSyncTaskResp(
        uuid = entity.uuid,
        triggerType = BridgeSyncTriggerType.fromWire(entity.triggerType) ?: BridgeSyncTriggerType.MANUAL,
        status = BridgeSyncTaskStatus.fromWire(entity.status) ?: BridgeSyncTaskStatus.PENDING,
        stats = parseStats(entity.statsJson),
        errorSummary = entity.errorSummary,
        // createdBy 存内部 id；出网换算成员 uuid（查询失败静默降级为 null 展示字段）
        createdBy = entity.createdBy?.let { runCatching { membershipRepository.findMembershipUuidById(it) }.getOrNull() },
        startedAt = entity.startedAt,
        finishedAt = entity.finishedAt,
        createdAt = entity.createdAt,
        updatedAt = entity.updatedAt,
    )

    /**
     * stats 按实体族合并：既有 stats_json 与回执 stats 同族同计数器累加，
     * 只出现在一侧的键原样保留（结果有序化随 JSON 序列化稳定）。
     */
    private fun mergeStats(existingJson: String?, incoming: Map<String, Map<String, Int>>?): String {
        if (incoming.isNullOrEmpty()) return existingJson ?: EMPTY_JSON_OBJECT
        val merged = parseStats(existingJson)?.mapValues { (_, counters) -> counters.toMutableMap() }
            ?.toMutableMap()
            ?: mutableMapOf()
        incoming.forEach { (entityType, counters) ->
            val bucket = merged.getOrPut(entityType) { mutableMapOf() }
            counters.forEach { (counter, value) -> bucket[counter] = (bucket[counter] ?: 0) + value }
        }
        return JSON_MAPPER.writeValueAsString(merged)
    }

    /** stats_json 解析：宽松解析，坏 JSON 静默回 null。 */
    private fun parseStats(raw: String?): Map<String, Map<String, Int>>? = raw?.let { value ->
        runCatching {
            @Suppress("UNCHECKED_CAST")
            val parsed = JSON_MAPPER.readValue(value, Map::class.java) as Map<String, Any?>
            parsed.mapValues { (_, counters) ->
                @Suppress("UNCHECKED_CAST")
                val typed = (counters as? Map<String, Any?>) ?: emptyMap()
                typed.mapValues { (_, v) -> (v as? Number)?.toInt() ?: 0 }
            }
        }.getOrNull()
    }

    /** sort（`code,-created_at`）→ 白名单 [SortField]；blank/空 → 默认 created_at desc。 */
    private fun sortFields(sort: String?): List<SortField<*>> = try {
        rsqlSortFields(sort, SORT_FIELDS).ifEmpty { DEFAULT_SORT }
    } catch (e: IllegalArgumentException) {
        throwError(ErrorCodeEnum.INVALID_PARAMETER, e.message ?: "无效的 sort 参数")
    }

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        val SORT_FIELDS: Map<String, Field<*>> = mapOf(
            "created_at" to IDENTITY_SOURCE_SYNC_TASKS.CREATED_AT,
            "updated_at" to IDENTITY_SOURCE_SYNC_TASKS.UPDATED_AT,
            "started_at" to IDENTITY_SOURCE_SYNC_TASKS.STARTED_AT,
            "finished_at" to IDENTITY_SOURCE_SYNC_TASKS.FINISHED_AT,
            "status" to IDENTITY_SOURCE_SYNC_TASKS.STATUS,
            "trigger_type" to IDENTITY_SOURCE_SYNC_TASKS.TRIGGER_TYPE,
        )
        val DEFAULT_SORT: List<SortField<*>> = listOf(IDENTITY_SOURCE_SYNC_TASKS.CREATED_AT.desc())

        const val EMPTY_JSON_OBJECT = "{}"
        const val ERROR_SUMMARY_MAX_LENGTH = 1000
        const val STALE_ERROR_SUMMARY = "tunnel_offline"
        const val ERROR_MESSAGE_NON_TERMINAL =
            "同步任务完结回执必须是终态（succeeded/partial_failed/failed），pending/running 不能完结"
        const val VALIDATION_MESSAGE_MANUAL_TRIGGER =
            "Sidecar 只能创建 scheduled/startup 同步任务，manual 由管理端触发"
    }
}
