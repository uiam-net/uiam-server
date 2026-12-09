package net.uiam.authz.annotation

/**
 * 数据权限注解
 *
 * 标记方法返回的数据需按当前用户数据范围（authz_role_data_permissions 通用档）过滤，
 * 由 [net.uiam.authz.security.DataPermissionAspect] 在结果层执行：
 * - ALL → 放行（不过滤）；
 * - SELF → 逐行按 [column] 字段与当前用户标识比对（字段值字符串化后相等即归属本人）；
 * - DEPT_ONLY / DEPT_AND_SUB / CUSTOM →
 *   设 [orgArgIndex]：整体门禁，校验该位置的方法参数（组织 uuid）在可见集内，不在则 403
 *   （适合"按组织查成员"这类集合级端点）；
 *   设 [deptColumn]：逐行按该字段（组织 uuid，可为集合字段）与可见组织集比对；
 *   仅设 [column]：行无组织维度时降级按 SELF 列过滤（部门范围 ⊇ 本人，欠暴露方向安全，
 *   如审计日志按 actor 记录）。
 *
 * 已知权衡（首期接受）：PageResult 在结果层过滤后，pagination.total 仍为过滤前的总数；
 * SQL 级数据范围注入留作后续演进。
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
@Target(AnnotationTarget.FUNCTION, AnnotationTarget.CLASS)
@Retention(AnnotationRetention.RUNTIME)
annotation class RequiresDataPermission(
    /**
     * SELF 范围判定字段：返回对象上的字段名（可为 @JsonIgnore 的内部字段），
     * 其值字符串化后等于当前用户标识即归属本人。
     */
    val column: String = "",

    /**
     * DEPT/CUSTOM 范围判定字段：返回对象上的字段名，其值为组织 uuid。
     */
    val deptColumn: String = "",

    /**
     * 组织参数下标（>=0 生效）：方法第 N 个参数为组织 uuid，
     * DEPT/CUSTOM 范围下校验其可见性（整体放行/拒绝，不做行过滤）。
     */
    val orgArgIndex: Int = -1,

    /**
     * 是否强制检查（忽略全局管理员直通）
     */
    val forceCheck: Boolean = false
)
