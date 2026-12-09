package net.uiam.authn.flow.engine

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import org.mockito.ArgumentMatchers.any
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.Mockito.mock
import org.mockito.Mockito.never
import org.mockito.Mockito.verify
import org.mockito.Mockito.`when`
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.repository.SpaceRepository

/**
 * [SpaceScopedLoginOptionsPort] 生产端口实现单测（终审 I3）：
 *
 * 复用 HostedLoginOptionsController 背后的同一 service 逻辑（connector 可用列表 +
 * passkey 开关，space 作用域）的语义固化：
 * - 会话无空间上下文 → 旧形状默认值（无社交、passkey/qr 开放），且不触达仓储；
 * - 空间可解析 → passkey 取 SpaceEntity.passkeyEnabled、connector 取 listEnabled 去重；
 * - 空间行缺失 / service 异常 → 展示层 fail-closed 降级（passkey 关、connector 空），
 *   不抛错、不阻断登录。
 */
class SpaceScopedLoginOptionsPortTest {

    private val spaceRepository = mock(SpaceRepository::class.java)
    private val connectorConfigService = mock(ConnectorConfigService::class.java)
    private val port = SpaceScopedLoginOptionsPort(spaceRepository, connectorConfigService)

    private fun space(passkeyEnabled: Boolean) = SpaceEntity(id = 5L, passkeyEnabled = passkeyEnabled)

    private fun connector(type: String?) = ConnectorConfigEntity(connectorType = type)

    @Test
    fun `null space context degrades to safe defaults without repository access`() {
        val availability = port.resolve(null)

        assertEquals(emptyList(), availability.connectorTypes, "无空间上下文不得下发社交选项")
        assertFalse(availability.passkeyEnabled, "无空间上下文默认关闭 passkey（1A 防无效按钮）")
        assertTrue(availability.qrEnabled)
        verify(spaceRepository, never()).findSpaceById(anyLong())
        verify(connectorConfigService, never()).listEnabled(anyLong(), any())
    }

    @Test
    fun `space scoped availability reads passkey flag and enabled connectors`() {
        `when`(spaceRepository.findSpaceById(5L)).thenReturn(space(passkeyEnabled = true))
        `when`(connectorConfigService.listEnabled(5L, null)).thenReturn(
            listOf(connector("google"), connector("wecom"), connector("google"), connector(null), connector(""))
        )

        val availability = port.resolve(5L)

        assertEquals(listOf("google", "wecom"), availability.connectorTypes, "connector 按启用清单去重，空类型剔除")
        assertTrue(availability.passkeyEnabled, "passkey 开关取自空间配置")
        assertTrue(availability.qrEnabled)
    }

    @Test
    fun `passkey disabled in space hides passkey option`() {
        `when`(spaceRepository.findSpaceById(6L)).thenReturn(space(passkeyEnabled = false))
        `when`(connectorConfigService.listEnabled(6L, null)).thenReturn(emptyList())

        val availability = port.resolve(6L)

        assertFalse(availability.passkeyEnabled)
    }

    @Test
    fun `missing space row or service failure degrades closed without throwing`() {
        `when`(spaceRepository.findSpaceById(7L)).thenReturn(null)
        `when`(connectorConfigService.listEnabled(7L, null)).thenThrow(RuntimeException("db down"))

        val availability = port.resolve(7L)

        assertEquals(emptyList(), availability.connectorTypes, "service 异常按空清单降级")
        assertFalse(availability.passkeyEnabled, "空间行缺失按 passkey 关闭降级")
        assertTrue(availability.qrEnabled, "qr 开关不受降级影响")
    }
}
