package net.uiam.authn.flow.engine

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Component
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.repository.SpaceRepository

/**
 * [FlowLoginOptionsPort] 生产实现（终审 I3）：space 作用域取自 flow 会话固化上下文
 * （[net.uiam.authn.flow.store.FlowSessionState.spaceInternalId]）：
 * - connector 可用列表：[ConnectorConfigService.listEnabled]（空间内已启用连接器，
 *   与 `GET /login/options` 的 connectors 同源同基线）；
 * - passkey 开关：[SpaceRepository.findSpaceById] → SpaceEntity.passkeyEnabled；
 * - qr 开关：恒 true（task-7 口径：扫码确认登录全 client 开放，无独立开关列）。
 *
 * 降级（与 LoginOptionsController 同哲学——展示层
 * 可用性不是安全门，各替代方式均有服务端验证强制）：
 * - 会话无空间上下文（spaceInternalId=null）→ 安全默认值：
 *   无社交、passkey 关闭、qr 开放（避免无空间上下文时渲染无效 Passkey 入口）；
 * - 空间行不存在 / 查询异常 → passkey 关闭、connector 空（fail-closed 露出），
 *   不抛错、不阻断登录流程。
 *
 * @author UIAM Team
 * @since 2026-09-19
 */
@Component
open class SpaceScopedLoginOptionsPort(
    private val spaceRepository: SpaceRepository,
    private val connectorConfigService: ConnectorConfigService,
) : FlowLoginOptionsPort {

    private val logger = LoggerFactory.getLogger(SpaceScopedLoginOptionsPort::class.java)

    override fun resolve(spaceInternalId: Long?): FlowLoginMethodAvailability {
        val spaceId = spaceInternalId ?: return FlowLoginMethodAvailability()

        val space = runCatching { spaceRepository.findSpaceById(spaceId) }
            .onFailure { logger.warn("解析空间 passkey 开关失败，按关闭降级: spaceId={} ({})", spaceId, it.message) }
            .getOrNull()

        val connectors = runCatching { connectorConfigService.listEnabled(spaceId) }
            .onFailure { logger.warn("解析空间社交连接器列表失败，按空降级: spaceId={} ({})", spaceId, it.message) }
            .getOrDefault(emptyList())
            .mapNotNull { it.connectorType?.takeIf { type -> type.isNotBlank() } }
            .distinct()

        return FlowLoginMethodAvailability(
            connectorTypes = connectors,
            passkeyEnabled = space?.passkeyEnabled == true,
            qrEnabled = true,
        )
    }
}
