package net.uiam.connector.core.domain.resp

/**
 * Connector 列表项
 *
 * @author UIAM Team
 * @since 2026-04-09
 */
data class ConnectorListItem(
    val type: String,
    val displayName: String,
    val icon: String,
    val enabled: Boolean,
)
