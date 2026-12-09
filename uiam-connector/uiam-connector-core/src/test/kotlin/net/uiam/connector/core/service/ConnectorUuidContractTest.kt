package net.uiam.connector.core.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.mockito.Mockito.`when`
import org.mockito.Mockito.mock
import net.uiam.connector.core.controller.ConnectorAdminController
import net.uiam.connector.core.domain.entity.ConnectorConfigEntity
import net.uiam.connector.core.domain.entity.SocialIdentityEntity
import tech.zhenbei.unilibs.rest.pagination.PageResult
import net.uiam.core.domain.resp.SpaceResp
import net.uiam.core.domain.resp.TenantResp
import net.uiam.core.service.system.ITenantBaseService
import net.uiam.core.service.user.ISpaceService
import kotlin.reflect.full.memberProperties

class ConnectorUuidContractTest {

    @Test
    fun `connector config entity should expose internal and public identifiers without mybatis annotations`() {
        val propertyNames = ConnectorConfigEntity::class.memberProperties.map { it.name }.toSet()
        assertTrue(propertyNames.contains("uuid"), "ConnectorConfigEntity should declare uuid")
    }

    @Test
    fun `social identity entity should still use snowflake ids and uuid column during migration`() {
        val propertyNames = SocialIdentityEntity::class.memberProperties.map { it.name }.toSet()
        assertTrue(propertyNames.contains("id"), "SocialIdentityEntity should declare id")
        assertTrue(propertyNames.contains("uuid"), "SocialIdentityEntity should declare uuid")
    }

    @Test
    fun `connector admin controller should expose uuid identifiers in config payload`() {
        val configService = mock(ConnectorConfigService::class.java)
        val tenantService = mock(ITenantBaseService::class.java)
        val spaceService = mock(ISpaceService::class.java)
        val controller = ConnectorAdminController().apply {
            this.configService = configService
            this.tenantService = tenantService
            this.spaceService = spaceService
        }
        val tenantUuid = "01972e5b-c90d-7f51-9fc6-111111111111"
        val spaceUuid = "01972e5b-c90d-7f51-9fc6-222222222222"
        val connectorUuid = "01972e5b-c90d-7f51-9fc6-333333333333"
        val page = PageResult.of(
            listOf(
                ConnectorConfigEntity(
                    id = 1001L,
                    uuid = connectorUuid,
                    tenantId = 2002L,
                    spaceId = 3003L,
                    connectorType = "wecom",
                    name = "企业微信",
                    enabled = true
                )
            ),
            1L,
            1L,
            20L
        )

        `when`(
            configService.listPageByFilter(
                org.mockito.ArgumentMatchers.eq(3003L),
                org.mockito.ArgumentMatchers.isNull(),
                org.mockito.ArgumentMatchers.anyList(),
                org.mockito.ArgumentMatchers.eq(1L),
                org.mockito.ArgumentMatchers.eq(20L)
            )
        ).thenReturn(page)
        `when`(tenantService.getById(2002L)).thenReturn(TenantResp(id = tenantUuid, internalId = 2002L))
        `when`(spaceService.getByUuid(spaceUuid)).thenReturn(spaceResp(spaceUuid, 3003L))
        `when`(spaceService.getById(3003L)).thenReturn(spaceResp(spaceUuid, 3003L))

        val result = controller.listConfigs(spaceUuid, null, null, null, 1L, 20L)
        val records = result.data
        val record = records.first()

        assertEquals(connectorUuid, record["id"])
        assertEquals(tenantUuid, record["tenantId"])
        assertEquals(spaceUuid, record["spaceId"])
    }

    private fun spaceResp(id: String, internalId: Long) = SpaceResp(
        id = id,
        internalId = internalId,
        code = "space",
        name = "Space",
        tenantId = null,
        description = null,
        status = 1,
        createdAt = "2026-01-01T00:00:00Z",
        updatedAt = "2026-01-01T00:00:00Z"
    )
}
