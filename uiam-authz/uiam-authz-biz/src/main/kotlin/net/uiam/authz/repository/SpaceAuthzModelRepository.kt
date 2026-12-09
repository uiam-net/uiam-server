package net.uiam.authz.repository

import java.time.LocalDateTime
import org.jooq.DSLContext
import org.springframework.stereotype.Repository
import net.uiam.core.repository.andTenantIdIfScoped
import net.uiam.db.tables.TenantSpaces

/**
 * 空间授权模型绑定 Repository（多模型权限系统）
 *
 * 绑定事实源 = `tenant_spaces.authz_model` 列（NOT NULL DEFAULT 'rbac'）。
 * 本仓储只做模型列的窄查询/更新，不承载 space 业务语义。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Repository
open class SpaceAuthzModelRepository(
    private val dsl: DSLContext
) {

    private val t = TenantSpaces.TENANT_SPACES

    /**
     * 查空间绑定的模型存储值（未删除行）；查无返回 null
     */
    open fun findAuthzModelBySpaceId(spaceId: Long): String? {
        return dsl.select(t.AUTHZ_MODEL)
            .from(t)
            .where(t.ID.eq(spaceId).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(0, String::class.java)
    }

    /**
     * 按 space id 查 uuid（Resp 组装用；查无返回 null）
     */
    open fun findSpaceUuidById(spaceId: Long): String? {
        return dsl.select(t.UUID)
            .from(t)
            .where(t.ID.eq(spaceId).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .limit(1)
            .fetchOne(0, String::class.java)
    }

    /**
     * 批量按 space id 查 uuid（列表 Resp 组装用，批量 IN 避免 N+1；API_CONVENTIONS §9.2）
     */
    open fun findSpaceUuidByIds(spaceIds: Collection<Long>): Map<Long, String> {
        if (spaceIds.isEmpty()) {
            return emptyMap()
        }
        return dsl.select(t.ID, t.UUID)
            .from(t)
            .where(t.ID.`in`(spaceIds).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .fetchMap(t.ID, t.UUID)
    }

    /**
     * 绑定模型（覆盖式更新）
     *
     * @return 受影响行数（0=空间不存在或已删除）
     */
    open fun updateAuthzModel(spaceId: Long, model: String, by: Long?): Int {
        return dsl.update(t)
            .set(t.AUTHZ_MODEL, model)
            .set(t.UPDATED_BY, by)
            .set(t.UPDATED_AT, LocalDateTime.now())
            .where(t.ID.eq(spaceId).and(t.DELETED_AT.isNull).andTenantIdIfScoped(t))
            .execute()
    }

    /**
     * 迭代 BFS 取全部后代 space id（绑定变更后级联 evict 缓存用）
     *
     * 总量上限 [MAX_DESCENDANTS]：防御脏数据环/超大子树，超出即截断（缓存晚点自然过期）。
     * 每层一句索引点查，避免递归 CTE 的双库方言差异。
     */
    open fun findDescendantIds(spaceId: Long): List<Long> {
        val result = mutableListOf<Long>()
        var frontier = listOf(spaceId)
        while (frontier.isNotEmpty() && result.size < MAX_DESCENDANTS) {
            val children = dsl.select(t.ID)
                .from(t)
                .where(t.PARENT_ID.`in`(frontier).and(t.DELETED_AT.isNull))
                .fetch(0, Long::class.java)
            result.addAll(children)
            frontier = children
        }
        return result
    }

    companion object {
        private const val MAX_DESCENDANTS = 500
    }
}
