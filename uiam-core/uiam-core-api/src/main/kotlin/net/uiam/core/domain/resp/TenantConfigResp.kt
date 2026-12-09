package net.uiam.core.domain.resp

import com.fasterxml.jackson.annotation.JsonIgnore
import com.fasterxml.jackson.annotation.JsonProperty

import java.io.Serializable
import java.time.LocalDateTime

/**
 * 租户配置响应
 *
 * @author UIAM Team
 * @since 2026-02-08
 */
data class TenantConfigResp(
    /**
     * 配置ID
     */
    @field:JsonProperty("id")
    val id: String? = null,

    /**
     * 内部数据库主键
     */
    @field:JsonIgnore
    val internalId: Long? = null,

    /**
     * 租户ID
     */
    @field:JsonProperty("tenant_id")
    val tenantId: String? = null,

    /**
     * 内部租户主键
     */
    @field:JsonIgnore
    val internalTenantId: Long? = null,

    /**
     * 配置键
     */
    @field:JsonProperty("key")
    val key: String? = null,

    /**
     * 配置值
     */
    @field:JsonProperty("value")
    val value: String? = null,

    /**
     * 数据类型：string, number, boolean, json
     */
    @field:JsonProperty("data_type")
    val dataType: String? = null,

    /**
     * 是否为公共配置（可被前端读取）
     */
    @field:JsonProperty("is_public")
    val isPublic: Boolean? = null,

    /**
     * 配置分组
     */
    @field:JsonProperty("config_group")
    val configGroup: String? = null,

    /**
     * 描述
     */
    @field:JsonProperty("description")
    val description: String? = null,

    /**
     * 创建时间
     */
    @field:JsonProperty("created_at")
    val createdAt: LocalDateTime? = null,

    /**
     * 更新时间
     */
    @field:JsonProperty("updated_at")
    val updatedAt: LocalDateTime? = null
) : Serializable {
    companion object {
        private const val serialVersionUID = 1L
    }
}
