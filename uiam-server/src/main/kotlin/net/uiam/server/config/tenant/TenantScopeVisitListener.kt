package net.uiam.server.config.tenant

import org.jooq.Clause
import org.jooq.Field
import org.jooq.Table
import org.jooq.VisitContext
import org.jooq.VisitListener
import org.slf4j.LoggerFactory
import net.uiam.core.context.RequestContext
import net.uiam.core.tenant.TenantScopedTables

/**
 * 租户隔离校验 VisitListener（P0 多租户中心化过滤方案 S2）。
 *
 * ## 职责
 *
 * **检测**任何对租户隔离表的 SELECT/UPDATE/DELETE 查询是否在 WHERE 子句中引用了
 * `tenant_id` 字段。缺失则按 mode 处理（LOG 模式记 warn，THROW 模式抛异常）。
 *
 * 这是 fail-closed 防御的最后一道防线：
 * - 第一道防线是 SpaceContextFilter 的 JWT-tenant 绑定（S4）
 * - 第二道防线是 repository 扩展函数让正确写法变简单（S3）
 * - 第三道（本 listener）兜底任何漏网的查询
 *
 * ## 为什么用 VisitListener 而非改写
 *
 * jOOQ 的 VisitListener 改写 WHERE 子句非常脆弱（嵌套 OR / 子查询 / JOIN ON
 * 的 AST 操作复杂，前作者曾放弃——见 unilibs SoftDeleteVisitListener.kt:49-53）。
 * 我们只做**检测**：遍历 AST 时记录"FROM 出现的表"和"WHERE 引用的 tenant_id 字段"，
 * 在查询子句结束时比对，比改写简单一个数量级，且不会改变 SQL 语义。
 *
 * ## jOOQ 遍历模型（实测 jOOQ 3.21.5）
 *
 * - `clauseStart(C)` 触发时，`ctx.queryPart()` 是子句的**容器**（如 `SelectFieldList`、
 *   `TableList`、`SelectQueryImpl`），而非单个 Field/Table。因此不能在 clauseStart 里
 *   读取具体的表名/字段名。
 * - 单个 `Table<*>` 和 `Field<*>` QueryPart 是在 **visitStart** 中才可见的。
 *   例：`visit TABLE:IDENTITY_MEMBERSHIPS`、`visit FIELD:TENANT_ID`。
 * - 子句嵌套：`SELECT` 外层 → `SELECT_FROM` → `TABLE_REFERENCE` → 内层 visit；
 *   `SELECT_WHERE` → `CONDITION_COMPARISON` → `FIELD_REFERENCE` → 内层 visit。
 *
 * 因此本 listener 的策略：
 * 1. `clauseStart(DML)` → 压入新 QueryScope（DML = SELECT/UPDATE/DELETE）
 * 2. `clauseStart(SELECT_WHERE)` → 标记"进入 WHERE 子句"
 * 3. `visitStart` → 若 queryPart 是租户隔离 Table，登记；若是 tenant_id/space_id Field
 *    **且当前在 WHERE 子句内**，置位 tenantIdReferenced
 * 4. `clauseEnd(SELECT_WHERE)` → 清除 WHERE 标记
 * 5. `clauseEnd(DML)` → 检查：有租户隔离表 + WHERE 未引用 tenant_id → 报告违规
 *
 * ## bypass 条件
 *
 * 以下情况跳过校验（详见 RequestContext.isTenantFilterBypassed）：
 * - 系统租户（tenantCode == "system"，由 sysv1 路径设置）
 * - 显式 bypass 标志（通过 runWithoutTenantFilter { }）
 * - 无 RequestContext（bootstrap、SystemInitService、迁移脚本——此时记 warn 防误用）
 *
 * ## 已知限制
 *
 * - JOIN ON 子句中的 tenant_id 引用不被识别为 WHERE 引用（jOOQ 用 TABLE_JOIN_ON 子句，
 *   不是 SELECT_WHERE）。LOG 模式可接受；THROW 模式下 S5 阶段需配合代码审查。
 * - 多表 JOIN 中，若任一表的 tenant_id 被 WHERE 引用即视为通过——可能漏判"JOIN 了租户表
 *   但只用 A.tenant_id 过滤、未过滤 B.tenant_id"的场景。
 * - INSERT 不校验（INSERT 无 WHERE，tenant_id 列由应用层填充）。
 * - 不识别原生 SQL（jOOQ DSL.sql(...)），这类查询的 queryPart 不是标准 Field/Table。
 *
 * @author UIAM Team
 * @since 1.0.0
 */
class TenantScopeVisitListener(
    private val mode: TenantFilterMode
) : VisitListener {

    companion object {
        private val log = LoggerFactory.getLogger(TenantScopeVisitListener::class.java)

        /** [VisitContext.data] 中存放 [QueryScopeStack] 的键。 */
        private const val DATA_KEY = "uiam.tenantFilter.scopeStack"

        /** DML 子句，每个都开启一个新的查询作用域。 */
        private val DML_CLAUSES = setOf(
            Clause.SELECT,
            Clause.UPDATE,
            Clause.DELETE
            // 注意：INSERT 不校验——INSERT 无 WHERE，tenant_id 列由应用层填充。
        )

        /** WHERE 子句变体，进入时开启"tenant 谓词检查窗口"。 */
        private val WHERE_CLAUSES = setOf(
            Clause.SELECT_WHERE,
            Clause.UPDATE_WHERE,
            Clause.DELETE_WHERE
        )

        /** 字段名，任一出现在 WHERE 即视为该查询已考虑租户隔离。 */
        private val TENANT_FIELD_NAMES = setOf("tenant_id", "space_id")
    }

    override fun clauseStart(ctx: VisitContext) {
        if (mode == TenantFilterMode.DISABLED) return

        val clause = ctx.clause()
        if (clause in DML_CLAUSES) {
            // 进入新的 DML 查询：压入一个空作用域
            stack(ctx).push(QueryScope())
            return
        }

        val scope = stack(ctx).current() ?: return
        if (clause in WHERE_CLAUSES) {
            scope.inWhereClause = true
        }
    }

    override fun clauseEnd(ctx: VisitContext) {
        if (mode == TenantFilterMode.DISABLED) return

        val clause = ctx.clause()

        // 退出 WHERE 子句：关闭检查窗口
        if (clause in WHERE_CLAUSES) {
            stack(ctx).current()?.inWhereClause = false
            return
        }

        if (clause !in DML_CLAUSES) return

        val stack = stack(ctx)
        val scope = stack.pop() ?: return

        // 查询作用域内有租户隔离表、且 WHERE 未引用任何 tenant_id/space_id 字段
        if (scope.tablesInQuery.isEmpty() || scope.tenantIdReferenced) {
            return
        }

        reportViolation(ctx, scope)
    }

    /**
     * 单个 QueryPart 被访问时触发——这里是唯一能读到具体 Table/Field 的地方。
     */
    override fun visitStart(ctx: VisitContext) {
        if (mode == TenantFilterMode.DISABLED) return

        val scope = stack(ctx).current() ?: return
        // queryPart() 在某些 clauseStart 上可能为 null（见类注释），安全转换
        val part: Any? = ctx.queryPart() as Any?

        when (part) {
            is Table<*> -> {
                val tableName = part.name?.lowercase() ?: return
                if (TenantScopedTables.requiresTenantId(tableName)) {
                    scope.tablesInQuery.add(tableName)
                }
            }
            is Field<*> -> {
                // 只在 WHERE 子句内识别 tenant_id/space_id 字段引用
                // （SELECT 列表里也会出现 tenant_id 列引用，但那不是谓词）
                if (scope.inWhereClause) {
                    val fieldName = part.name?.lowercase() ?: return
                    if (fieldName in TENANT_FIELD_NAMES) {
                        scope.tenantIdReferenced = true
                    }
                }
            }
        }
    }

    override fun visitEnd(ctx: VisitContext) = Unit

    // ========== 内部 ==========

    private fun reportViolation(ctx: VisitContext, scope: QueryScope) {
        // bypass 检查：系统租户 / 显式标志 / 无 RequestContext
        if (RequestContext.isTenantFilterBypassed()) {
            // 无 RequestContext 时记 warn，防止业务代码意外在 bootstrap 阶段查询租户表
            if (RequestContext.getTenantId() == null && !RequestContext.hasAttribute(
                    net.uiam.core.context.RequestContext.KEY_BYPASS_TENANT_FILTER
                )
            ) {
                log.warn(
                    "Tenant-scoped query without RequestContext (bootstrap?): tables={}, " +
                        "this may indicate business code running outside a request thread. SQL preview: {}",
                    scope.tablesInQuery,
                    renderSqlPreview(ctx)
                )
            }
            return
        }

        val tablesJoined = scope.tablesInQuery.joinToString(", ")

        when (mode) {
            TenantFilterMode.DETECT_LOG -> {
                log.warn(
                    "Tenant isolation violation (DETECT_LOG): query on tenant-scoped table(s) [{}] " +
                        "does not reference tenant_id/space_id in WHERE. " +
                        "Add `.and(t.TENANT_ID.eq(RequestContext.requireTenantId()))` or use the " +
                        "`andTenantScoped()` extension. SQL preview: {}",
                    tablesJoined,
                    renderSqlPreview(ctx)
                )
            }
            TenantFilterMode.DETECT_THROW -> {
                val msg = "Query on tenant-scoped table(s) [$tablesJoined] bypassed tenant isolation filter; " +
                    "add a tenant_id predicate or wrap with runWithoutTenantFilter { } if intentional."
                log.error("Tenant isolation violation (DETECT_THROW): {}", msg)
                throw TenantFilterViolationException(msg, scope.tablesInQuery.toList())
            }
            TenantFilterMode.DISABLED -> Unit
        }
    }

    /**
     * 安全地获取当前渲染中的 SQL 预览（截断到 200 字符避免日志爆炸）。
     *
     * BindContext（参数绑定模式）没有 render()，会抛 UnsupportedOperationException——
     * 这种情况下回退到 "<unavailable>"。
     */
    private fun renderSqlPreview(ctx: VisitContext): String =
        runCatching {
            ctx.renderContext()?.render()?.take(200) ?: "<no render context>"
        }.getOrElse { "<unavailable>" }

    private fun stack(ctx: VisitContext): QueryScopeStack {
        val data = ctx.data()
        @Suppress("UNCHECKED_CAST")
        var stack = data[DATA_KEY] as? QueryScopeStack
        if (stack == null) {
            stack = QueryScopeStack()
            data[DATA_KEY] = stack
        }
        return stack
    }

    /** 查询作用域：一次 DML 子句内的累积状态。 */
    private class QueryScope {
        /** FROM/INTO/UPDATE 中出现的、需要 tenant 谓词的表名集合。 */
        val tablesInQuery: MutableSet<String> = mutableSetOf()
        /** WHERE 子句中是否引用了 tenant_id 或 space_id 字段。 */
        var tenantIdReferenced: Boolean = false
        /** 是否正在遍历 WHERE 子句（用于区分 SELECT 列表 vs WHERE 谓词中的字段引用）。 */
        var inWhereClause: Boolean = false
    }

    /** 简单的栈，支持嵌套子查询。 */
    private class QueryScopeStack {
        private val frames: ArrayDeque<QueryScope> = ArrayDeque()

        fun push(scope: QueryScope) = frames.addLast(scope)
        fun pop(): QueryScope? = if (frames.isEmpty()) null else frames.removeLast()
        fun current(): QueryScope? = frames.lastOrNull()
    }
}
