package net.uiam.authz.engine

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import net.uiam.authz.domain.entity.RoleConflictEntity
import net.uiam.authz.domain.entity.RoleEntity
import net.uiam.authz.domain.enums.RoleConflictTypeEnum
import net.uiam.authz.repository.RoleConflictRepository
import net.uiam.authz.repository.SubjectRoleRepository
import net.uiam.core.context.runWithTenantId
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * RBAC2 约束判定服务（NIST RBAC：SSD/DSD 职责分离 + 角色基数）
 *
 * 三个 enforcement 入口：
 * - **SSD（静态职责分离）**：[assertSsdAllowed] 在角色分配通道调用（assignToUser /
 *   batchAssignToUsers / assignToMachine / addUsersToRole；access-request 审批
 *   经 assignToUser 自动覆盖）。比对主体当前**生效角色**（直接 + 组继承，
 *   与 JWT authorities 同源），与新角色构成 SSD 对即拒绝——事务回滚，fail-closed。
 * - **DSD（动态职责分离）**：[filterDsdActivationConflicts] 在 JWT authorities 组装处调用
 *   （SecurityConfig 单一汇入点）。DSD 对允许持有、限制同会话激活：保留 level
 *   更高者（同 level 保留 id 较小者，确定性），落选角色不注入 ROLE_/PERM_
 *   authorities 并记 warn。查询失败降级为不过滤（可用性优先；SSD 分配守卫不受影响，
 *   仍 fail-closed）。
 * - **基数约束**：[assertRoleCardinalityAllowed] 在分配通道写库前调用——角色直接
 *   持有数（USER+MACHINE）加新增量将超 `max_members` 即拒绝。组织/组继承不计入
 *   （与 SoD "只看直接分配面"的边界一致）；并发分配存在检查-写入竞窗（管理路径
 *   低频，接受；DB 层强制需触发器，不做）。
 *
 * 约束数据带缓存（`authz:role-conflicts`），管理端写路径负责 evict。
 *
 * @author UIAM Team
 * @since 2026-09-16
 */
@Service
open class SodConstraintService(
    private val roleConflictRepository: RoleConflictRepository,
    private val subjectRoleRepository: SubjectRoleRepository,
) {

    private val logger = LoggerFactory.getLogger(SodConstraintService::class.java)

    /**
     * SSD 分配守卫：主体若已持有与新角色互斥（SSD）的角色则抛业务异常。
     *
     * @param subjectId 主体内部ID（USER/MACHINE 的 membership id）
     * @param newRole 待分配角色（含 code 供错误信息）
     * @param tenantId 主体租户（生效角色按该租户裁剪，与 token 侧一致）
     */
    open fun assertSsdAllowed(subjectId: Long, newRole: RoleEntity, tenantId: Long) {
        val existingRoles = runWithTenantId(tenantId) {
            subjectRoleRepository.selectAllEffectiveRoles(subjectId)
        }
        val newRoleId = newRole.id ?: return
        val existingById = existingRoles
            .filter { it.id != null && it.id != newRoleId }
            .associateBy { requireNotNull(it.id) }
        if (existingById.isEmpty()) {
            return
        }

        val constraints = roleConflictRepository.findActiveConflicts(tenantId, RoleConflictTypeEnum.SSD)
        for (constraint in constraints) {
            if (!constraint.involves(newRoleId)) {
                continue
            }
            val counterpart = constraint.counterpartOf(newRoleId)?.let { existingById[it] } ?: continue
            throwError(
                ErrorCodeEnum.ROLE_CONFLICT_SSD_VIOLATION,
                "角色 [%s] 与用户已持有角色 [%s] 存在 SSD 职责分离冲突（%s），不能同时分配",
                newRole.code ?: newRoleId.toString(),
                counterpart.code ?: counterpart.id.toString(),
                constraint.description ?: constraint.uuid ?: "",
            )
        }
    }

    /**
     * DSD 激活过滤：对一组待激活角色应用 DSD 约束，返回保留集与被裁剪明细。
     *
     * 每个命中的 DSD 对裁掉"较弱"角色（level 低者；同 level 裁 id 较大者），
     * 保证过滤后集合不含任何完整 DSD 对。角色数 < 2 或无约束时原样返回。
     */
    open fun filterDsdActivationConflicts(roles: List<RoleEntity>, tenantId: Long?): DsdActivationResult {
        if (roles.size < 2) {
            return DsdActivationResult(roles, emptyList())
        }
        return try {
            val constraints = roleConflictRepository.findActiveConflicts(tenantId, RoleConflictTypeEnum.DSD)
            if (constraints.isEmpty()) {
                return DsdActivationResult(roles, emptyList())
            }
            val byId = roles.mapNotNull { role -> role.id?.let { it to role } }.toMap()
            val dropped = LinkedHashMap<Long, DroppedRole>()
            for (constraint in constraints) {
                val a = constraint.roleIdA?.let { byId[it] } ?: continue
                val b = constraint.roleIdB?.let { byId[it] } ?: continue
                val winner = prefer(a, b)
                val loser = if (winner === a) b else a
                val loserId = loser.id ?: continue
                if (dropped.containsKey(loserId)) {
                    continue
                }
                dropped[loserId] = DroppedRole(loser, winner, constraint)
            }
            if (dropped.isEmpty()) {
                DsdActivationResult(roles, emptyList())
            } else {
                DsdActivationResult(roles.filter { it.id !in dropped.keys }, dropped.values.toList())
            }
        } catch (e: Exception) {
            logger.error("DSD 激活过滤查询失败，本次降级为不过滤（可用性优先）: tenantId={}", tenantId, e)
            DsdActivationResult(roles, emptyList())
        }
    }

    /** 保留者偏好：level 高者胜；同 level id 较小者胜（确定性，避免并列抖动）。 */
    private fun prefer(a: RoleEntity, b: RoleEntity): RoleEntity {
        val levelA = a.level ?: 1
        val levelB = b.level ?: 1
        return when {
            levelA != levelB -> if (levelA > levelB) a else b
            else -> if ((a.id ?: 0) <= (b.id ?: 0)) a else b
        }
    }

    /**
     * 基数守卫（RBAC2）：角色直接持有数 + 新增量将超 `max_members` 则抛业务异常。
     *
     * 只计直接分配（USER+MACHINE）；组织/组继承不计入。[additionalSubjects] 是本次
     * 实际将插入的新绑定数（批量通道在过滤既有持有者后传入）。
     */
    open fun assertRoleCardinalityAllowed(role: RoleEntity, additionalSubjects: Int) {
        val max = role.maxMembers ?: return
        val roleId = role.id ?: return
        if (additionalSubjects <= 0) {
            return
        }
        val current = subjectRoleRepository.countDirectSubjectsByRole(roleId)
        logger.warn(
            "SOD-CARDINALITY-DEBUG: role={}, code={}, max={}, current={}, additional={}",
            roleId, role.code, max, current, additionalSubjects,
        )
        throwError(
            should = current + additionalSubjects > max,
            errorCode = ErrorCodeEnum.ROLE_CARDINALITY_EXCEEDED,
            message = "角色 [%s] 持有数将超上限（当前 %d + 新增 %d > 上限 %d）",
            role.code ?: roleId.toString(),
            current,
            additionalSubjects,
            max,
        )
    }

    /** DSD 过滤结果：保留角色 + 被裁剪明细（供调用方记日志/审计）。 */
    data class DsdActivationResult(
        val keptRoles: List<RoleEntity>,
        val droppedRoles: List<DroppedRole>,
    )

    /** 被裁剪的角色及其冲突上下文。 */
    data class DroppedRole(
        val role: RoleEntity,
        val keptCounterpart: RoleEntity,
        val constraint: RoleConflictEntity,
    )
}
