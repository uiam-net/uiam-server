package net.uiam.connector.core.domain.entity

import java.time.OffsetDateTime

/**
 * Connector 配置实体
 *
 * 存储空间级别的社交登录连接器配置信息。
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class ConnectorConfigEntity(

    var id: Long? = null,

    var uuid: String? = null,

    /** 租户 ID（冗余字段，便于隔离查询） */
    var tenantId: Long? = null,

    /** 空间 ID */
    var spaceId: Long? = null,

    /** Connector 类型代码 */
    var connectorType: String? = null,

    /** 显示名称 */
    var name: String? = null,

    /** JSON 格式配置 */
    var config: String? = null,

    /** 是否启用 */
    var enabled: Boolean = false,

    /** 创建人 */
    var createdBy: Long? = null,

    /** 更新人 */
    var updatedBy: Long? = null,

    /** 创建时间 */
    var createdAt: OffsetDateTime? = null,

    /** 更新时间 */
    var updatedAt: OffsetDateTime? = null,

)
