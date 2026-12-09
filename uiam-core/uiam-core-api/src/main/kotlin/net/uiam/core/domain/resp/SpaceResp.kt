package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore

/**
 * 空间响应对象
 *
 * @author UIAM Team
 * @since 2026-02-26
 */
data class SpaceResp(
    val id: String,
    @field:JsonIgnore
    val internalId: Long? = null,
    val code: String,
    val name: String,
    val tenantId: String?,
    @field:JsonIgnore
    val internalTenantId: Long? = null,
    val description: String?,
    val status: Int,
    val createdAt: String,  // ISO 8601 格式
    val updatedAt: String,  // ISO 8601 格式，用于排序
    
    // 空间类型和模式
    val type: String = "project",  // project, department, team（保留字段但不在 UI 使用）
    val mode: String = "eiam",     // eiam 或 ciam
    val protection: String = "CUSTOM", // SYSTEM=系统内置（不可删除），CUSTOM=用户创建
    val tier: String = "tenant",   // system/tenant/workspace/resource 空间分级
    
    // 统计信息
    val userCount: Int = 0,
    val appCount: Int = 0,

    // Passkey 配置
    val passkeyEnabled: Boolean = false,
    val passkeyRpId: String? = null,
    val passkeyRpName: String? = null,
    val passkeyRpOrigin: String? = null,
    val passkeyTimeout: Int? = null,
    val passkeyUserVerification: String? = null,
    val passkeyAttestation: String? = null
)
