package net.uiam.authz.domain.resp

import com.fasterxml.jackson.annotation.JsonProperty
import java.io.Serializable
import java.time.LocalDateTime

/**
 * 权限使用分析行（permission-usage-analysis S5）。
 *
 * 一行 = 租户的一个绑定权限 × 端点 × 聚合使用事实（authz_api_usage × authz_permissions
 * 读时 join，窗口口径见 [net.uiam.authz.domain.enums.PermissionUsageStatusEnum]）。
 *
 * @author UIAM Team
 * @since 2026-09-13
 */
data class PermissionUsageAnalysisResp(

    /** 权限 uuid（自标识；内部雪花 id 不外泄） */
    @field:JsonProperty("permission_uuid")
    val permissionUuid: String? = null,

    /** 权限码 */
    @field:JsonProperty("code")
    val code: String? = null,

    /** 权限名称 */
    @field:JsonProperty("name")
    val name: String? = null,

    /** 权限类型（api/button） */
    @field:JsonProperty("type")
    val type: String? = null,

    /** 权限分类 */
    @field:JsonProperty("category")
    val category: String? = null,

    /** 绑定 HTTP 方法 */
    @field:JsonProperty("method")
    val method: String? = null,

    /** 绑定端点模板（归一化形态，变量段为 {id}） */
    @field:JsonProperty("path")
    val path: String? = null,

    /** 授予该权限的未删角色数（僵尸优先级参考） */
    @field:JsonProperty("role_count")
    val roleCount: Int = 0,

    /** 全历史采样调用总数 */
    @field:JsonProperty("total_use_count")
    val totalUseCount: Long = 0,

    /** 全历史去重成员数 */
    @field:JsonProperty("member_count")
    val memberCount: Int = 0,

    /** 窗口内活跃成员数（last_used_at 落在窗口内的成员） */
    @field:JsonProperty("active_member_count")
    val activeMemberCount: Int = 0,

    /** 最近一次使用（无使用行为 null） */
    @field:JsonProperty("last_used_at")
    val lastUsedAt: LocalDateTime? = null,

    /** 使用状态：ACTIVE / DORMANT / NEVER_USED */
    @field:JsonProperty("usage_status")
    val usageStatus: String? = null,
) : Serializable
