package net.uiam.server.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.context.ApplicationEventPublisher
import net.uiam.authn.domain.entity.ApplicationEntity
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.repository.SpaceRepository

/**
 * Task 2: [TenantInitializationService] default login client seed (`default_space_code` + `is_cross_tenant=false`).
 */
class TenantInitializationServiceTest {

    private val applicationStore = Mockito.mock(ApplicationRepository::class.java)
    private val eventPublisher = Mockito.mock(ApplicationEventPublisher::class.java)
    private val spaceRepository = Mockito.mock(SpaceRepository::class.java)

    private val service = TenantInitializationService(
        applicationStore = applicationStore,
        eventPublisher = eventPublisher,
        spaceRepository = spaceRepository
    )

    private fun stubInsertCapture(): MutableList<ApplicationEntity> {
        val captured = mutableListOf<ApplicationEntity>()
        Mockito.`when`(applicationStore.findAppByName(10L, "UIAM Login Client")).thenReturn(null)
        Mockito.`when`(applicationStore.insertApp(Mockito.any(ApplicationEntity::class.java) ?: ApplicationEntity()))
            .thenAnswer { inv ->
                val entity = inv.getArgument<ApplicationEntity>(0)
                entity.id = 99L
                entity.uuid = "app-uuid-99"
                captured += entity
                1
            }
        return captured
    }

    @Test
    fun `sets defaultSpaceCode to default when default space exists and keeps isCrossTenant false`() {
        val captured = stubInsertCapture()
        Mockito.`when`(spaceRepository.findSpaceByCode(10L, "default"))
            .thenReturn(SpaceEntity(id = 1L, uuid = "sp-default", tenantId = 10L, code = "default"))

        service.initializeDefaultLoginApplication(10L, "acme", null)

        val saved = captured.single()
        assertEquals("acme-login-client", saved.clientId)
        assertEquals("default", saved.defaultSpaceCode)
        assertFalse(saved.isCrossTenant)
    }

    @Test
    fun `falls back to portal space when default space is absent`() {
        val captured = stubInsertCapture()
        Mockito.`when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(null)
        Mockito.`when`(spaceRepository.findSpaceByCode(10L, "portal"))
            .thenReturn(SpaceEntity(id = 2L, uuid = "sp-portal", tenantId = 10L, code = "portal"))

        service.initializeDefaultLoginApplication(10L, "acme", null)

        val saved = captured.single()
        assertEquals("portal", saved.defaultSpaceCode)
        assertFalse(saved.isCrossTenant)
    }

    @Test
    fun `leaves defaultSpaceCode null when neither default nor portal space exists`() {
        val captured = stubInsertCapture()
        Mockito.`when`(spaceRepository.findSpaceByCode(10L, "default")).thenReturn(null)
        Mockito.`when`(spaceRepository.findSpaceByCode(10L, "portal")).thenReturn(null)

        service.initializeDefaultLoginApplication(10L, "acme", null)

        val saved = captured.single()
        assertNull(saved.defaultSpaceCode)
        assertFalse(saved.isCrossTenant)
    }
}
