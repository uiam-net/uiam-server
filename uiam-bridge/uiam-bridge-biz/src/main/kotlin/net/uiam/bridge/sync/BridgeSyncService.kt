package net.uiam.bridge.sync

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.bridge.domain.req.BridgeSyncBatchReq
import net.uiam.bridge.domain.resp.BridgeSyncBatchResp
import net.uiam.bridge.domain.resp.BridgeSyncCounts
import net.uiam.bridge.domain.resp.BridgeSyncFailure
import net.uiam.bridge.service.IBridgeSyncTaskService
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.domain.enums.bridge.SovereigntyMode
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.OffsetDateTime
import tools.jackson.databind.json.JsonMapper

/**
 * 入站同步批次服务（legacy ERP sidecar bridge，POST /v1/bridge/sources/{uuid}/sync-batches）
 *
 * 一个批次 = 单一实体族的一组条目，幂等落库：
 * - 批次门禁：`uiam_master` 主权拒批（409）；条目数 > 500 拒批（400）；
 * - 簿记：首个批次 `attachBatch` 把 pending 任务推进 running，批次末尾 `mergeCounts` 合并计数；
 * - 执行：每条目独立事务（[BridgeSyncRunner.inSyncTransaction]，含同步源标记 + 源租户上下文），
 *   条目间互不牵连；ProblemException 按条目上报 code/message，其他异常归一
 *   `internal_error`（日志只带 external id，不落整条负载——user 条目含联系方式）；
 * - 修复：ORG/USER 批次结尾跑 [OrgRefRepair.repair]（两阶段引用解析第二阶段），
 *   修复失败不失败批次、不计入 counts；
 * - 水位线：非 null `next_cursor` 盖写 `sync_cursors[entity_type]`（null 保持原值），
 *   `last_synced_at = now`，无论条目成败都落库。
 *
 * @author UIAM Team
 */
@Service
open class BridgeSyncService(
    private val runner: BridgeSyncRunner,
    private val handlers: List<BridgeEntitySyncHandler>,
    private val identitySourceRepository: IdentitySourceRepository,
    private val orgRefRepair: OrgRefRepair,
    private val syncTaskService: IBridgeSyncTaskService,
) {

    private val log = LoggerFactory.getLogger(javaClass)

    /**
     * 幂等落库一个批次；返回逐条目计数与失败明细。
     */
    open fun applyBatch(source: IdentitySourceEntity, req: BridgeSyncBatchReq): BridgeSyncBatchResp {
        if (source.sovereigntyMode == SovereigntyMode.UIAM_MASTER) {
            throwError(ErrorCodeEnum.SOVEREIGNTY_ALREADY_UIAM_MASTER)
        }
        if (req.items.size > MAX_BATCH_ITEMS) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, MESSAGE_BATCH_TOO_LARGE)
        }
        val sourceId = source.id
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "身份源内部ID缺失: ${source.uuid}")
        val handler = handlers.firstOrNull { it.entityType == req.entityType }
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "不支持的实体类型: ${req.entityType}")

        syncTaskService.attachBatch(source, req.syncTaskUuid)

        var created = 0
        var updated = 0
        var unchanged = 0
        var skippedClaimed = 0
        var failed = 0
        val failures = mutableListOf<BridgeSyncFailure>()

        req.items.forEachIndexed { index, item ->
            val externalId = item[KEY_EXTERNAL_ID]?.toString()
            try {
                // 条目独立事务：异常抛出点在事务回滚之后（无半写状态，含绑定行）
                when (runner.inSyncTransaction(source) { handler.upsert(source, item) }) {
                    BridgeUpsertOutcome.CREATED -> created++
                    BridgeUpsertOutcome.UPDATED -> updated++
                    BridgeUpsertOutcome.UNCHANGED -> unchanged++
                    BridgeUpsertOutcome.SKIPPED_CLAIMED -> skippedClaimed++
                }
            } catch (ex: ProblemException) {
                failed++
                failures += BridgeSyncFailure(index, externalId, ex.code, ex.message)
            } catch (ex: Exception) {
                failed++
                failures += BridgeSyncFailure(index, externalId, CODE_INTERNAL_ERROR, MESSAGE_INTERNAL_ERROR)
                // 日志只带定位字段（sourceUuid/entityType/externalId），不落整条负载
                log.warn(
                    "同步条目失败: sourceUuid={}, entityType={}, externalId={}, reason={}",
                    source.uuid, req.entityType.code, externalId, ex.javaClass.simpleName,
                )
            }
        }

        // 两阶段引用修复（仅 ORG/USER 批次；失败已逐条消化，不失败批次）
        if (req.entityType == BridgeEntityType.ORG || req.entityType == BridgeEntityType.USER) {
            orgRefRepair.repair(source)
        }

        val counts = BridgeSyncCounts(created, updated, unchanged, skippedClaimed, failed)
        syncTaskService.mergeCounts(source, req.syncTaskUuid, req.entityType, counts.toCounterMap())
        persistCursor(sourceId, source.syncCursors, req)

        return BridgeSyncBatchResp(
            entityType = req.entityType,
            acceptedCursor = req.nextCursor,
            counts = counts,
            failed = failures,
        )
    }

    /** 水位线落库：非 null 游标盖写同实体族游标，last_synced_at 总是推进。 */
    private fun persistCursor(sourceId: Long, currentCursors: String?, req: BridgeSyncBatchReq) {
        val cursors = parseSyncCursors(currentCursors).toMutableMap()
        req.nextCursor?.let { cursors[req.entityType.code] = it }
        identitySourceRepository.updateSyncState(sourceId, JSON_MAPPER.writeValueAsString(cursors), OffsetDateTime.now())
    }

    /** sync_cursors JSON 宽松解析（坏 JSON 回空 map，与 manifest 口径一致）。 */
    private fun parseSyncCursors(raw: String?): Map<String, String> = raw?.let { value ->
        runCatching {
            @Suppress("UNCHECKED_CAST")
            val parsed = JSON_MAPPER.readValue(value, Map::class.java) as Map<String, Any?>
            parsed.mapValues { (_, v) -> v?.toString() ?: "" }
        }.getOrNull()
    } ?: emptyMap()

    private fun BridgeSyncCounts.toCounterMap(): Map<String, Int> = mapOf(
        COUNTER_CREATED to created,
        COUNTER_UPDATED to updated,
        COUNTER_UNCHANGED to unchanged,
        COUNTER_SKIPPED_CLAIMED to skippedClaimed,
        COUNTER_FAILED to failed,
    )

    private companion object {
        val JSON_MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        const val MAX_BATCH_ITEMS = 500
        const val MESSAGE_BATCH_TOO_LARGE = "单批条目数不能超过 500"
        const val CODE_INTERNAL_ERROR = "internal_error"
        const val MESSAGE_INTERNAL_ERROR = "同步失败"
        const val KEY_EXTERNAL_ID = "external_id"
        const val COUNTER_CREATED = "created"
        const val COUNTER_UPDATED = "updated"
        const val COUNTER_UNCHANGED = "unchanged"
        const val COUNTER_SKIPPED_CLAIMED = "skipped_claimed"
        const val COUNTER_FAILED = "failed"
    }
}
