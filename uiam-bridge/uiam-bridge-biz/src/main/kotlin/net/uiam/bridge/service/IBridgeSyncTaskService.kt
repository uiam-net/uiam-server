package net.uiam.bridge.service

import net.uiam.bridge.domain.enums.BridgeSyncTriggerType
import net.uiam.bridge.domain.req.BridgeSyncTaskCompleteReq
import net.uiam.bridge.domain.resp.BridgeSyncTaskResp
import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.Duration

/**
 * 同步任务服务（legacy ERP sidecar bridge）
 *
 * 声明在 bridge-biz（而非 bridge-api）：签名引用 [IdentitySourceEntity]（core-biz 类型），
 * 而 bridge-api 只依赖 core-api（与 `IMembershipAttributeValuesService` 同款裁定）。
 * 本任务仅声明接口；Task 5（BridgeSyncTaskService）提供实现并接线运行时端点。
 *
 * @author UIAM Team
 */
interface IBridgeSyncTaskService {

    /** 管理端手动触发（POST /admv1/identity-sources/{uuid}/sync-tasks）；先收割超时 pending 任务 */
    fun createManual(sourceUuid: String): BridgeSyncTaskResp

    /** Sidecar 领取通道创建（scheduled / startup） */
    fun createFromSidecar(source: IdentitySourceEntity, trigger: BridgeSyncTriggerType): BridgeSyncTaskResp

    /** Sidecar 首个批次挂到任务上：pending → running（taskUuid 为空 = 无任务语义，no-op） */
    fun attachBatch(source: IdentitySourceEntity, taskUuid: String?)

    /**
     * 批次落库后的分实体族计数合并（同族同计数器累加，语义同 [complete] 的 stats 合并）。
     * taskUuid 为空/未知/越源/任务非 running 一律容错 no-op（批次落库优先于任务簿记）。
     */
    fun mergeCounts(source: IdentitySourceEntity, taskUuid: String?, entityType: BridgeEntityType, counts: Map<String, Int>)

    /** Sidecar 终态回执：status/stats/finished_at 落库（errorSummary 截断到 1000 字符） */
    fun complete(source: IdentitySourceEntity, taskUuid: String, req: BridgeSyncTaskCompleteReq): BridgeSyncTaskResp

    /** 单任务查询（校验任务归属该源） */
    fun get(sourceUuid: String, taskUuid: String): BridgeSyncTaskResp

    /** 源下任务分页（统一查询标准入口） */
    fun pageBySource(sourceUuid: String, sort: String?, page: Long, size: Long): PageResult<BridgeSyncTaskResp>

    /** 收割超时 pending 任务（默认 15 分钟无 Sidecar 领取 → failed / tunnel_offline） */
    fun expireStale(sourceId: Long, olderThan: Duration = Duration.ofMinutes(15))
}
