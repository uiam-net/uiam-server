package net.uiam.bridge.sync

import net.uiam.core.domain.entity.IdentitySourceEntity
import net.uiam.core.domain.enums.bridge.BridgeEntityType

/**
 * 同步批次单实体族处理器（legacy ERP sidecar bridge）
 *
 * 每个实现绑定一种 [BridgeEntityType]，在 `BridgeSyncRunner.inSyncTransaction` 的事务 +
 * 同步上下文内被调用；upsert 语义（绑定查找 → 变更检测 → 创建/更新/接管）的共享规则由
 * [BridgeBindingSupport] 承载，实现只写实体族差异逻辑。
 *
 * @author UIAM Team
 */
interface BridgeEntitySyncHandler {

    /** 本处理器服务的实体族 */
    val entityType: BridgeEntityType

    /**
     * 幂等 upsert 一个条目。
     *
     * @param source 通过强绑定守卫的 Sidecar 身份源
     * @param item 条目负载（snake_case 键的无类型 map）
     * @return 条目结果（计数口径）
     * @throws tech.zhenbei.unilibs.rest.problem.ProblemException 业务失败（批次按条目捕获上报）
     */
    fun upsert(source: IdentitySourceEntity, item: Map<String, Any?>): BridgeUpsertOutcome
}

/**
 * 单条目结果（批次计数口径）。
 */
enum class BridgeUpsertOutcome {

    /** 新建（绑定与新内部对象同时产生） */
    CREATED,

    /** 更新既有对象（含接管 adoption 命中存量对象的路径） */
    UPDATED,

    /** 负载哈希未变且无待回填引用，短路跳过 */
    UNCHANGED,

    /** hybrid 主权下 managed_by_source = false 的对象已由 UIAM claim，跳过同步 */
    SKIPPED_CLAIMED,
}
