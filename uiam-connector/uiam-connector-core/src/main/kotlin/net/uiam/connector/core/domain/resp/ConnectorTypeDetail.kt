package net.uiam.connector.core.domain.resp

/**
 * Connector 类型详情
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class ConnectorTypeDetail(
    val code: String,
    val displayName: String,
    val description: String,
    val icon: String,
    val configFields: List<ConfigFieldDef>,
)

/**
 * 配置字段定义
 */
data class ConfigFieldDef(
    val name: String,
    val label: String,
    val type: String,
    val required: Boolean,
    val placeholder: String? = null,
)
