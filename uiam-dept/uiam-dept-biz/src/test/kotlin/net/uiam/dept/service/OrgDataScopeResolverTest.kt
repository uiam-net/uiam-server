package net.uiam.dept.service

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import org.mockito.Mockito.mock
import org.mockito.Mockito.`when`
import org.mockito.Mockito.verify
import org.mockito.ArgumentMatchers.anyLong
import org.mockito.ArgumentMatchers.anyString
import org.mockito.Mockito.never
import org.mockito.Mockito.verifyNoInteractions
import net.uiam.dept.domain.entity.OrgMembershipRelationEntity
import net.uiam.dept.domain.entity.OrganizationEntity
import net.uiam.dept.repository.OrgMembershipRelationRepository
import net.uiam.dept.repository.OrganizationRepository

/**
 * 组织数据范围解析器单测（数据权限 C2，DEPT 档位）。
 *
 * 验证：主组织选取（isPrimary 优先、无主标记时退回首条）、组织缺档返回 null、
 * 子树展开（物化路径 descendants + 自身；组织缺失/路径为空 → 空集）。
 */
class OrgDataScopeResolverTest {

    private val organizationRepository: OrganizationRepository = mock(OrganizationRepository::class.java)
    private val relationRepository: OrgMembershipRelationRepository = mock(OrgMembershipRelationRepository::class.java)

    private val resolver = OrgDataScopeResolver(organizationRepository, relationRepository)

    private fun relation(orgId: Long, isPrimary: Boolean = false) = OrgMembershipRelationEntity(
        id = orgId * 10, uuid = "rel-$orgId", orgId = orgId, membershipId = 77L,
        tenantId = 200L, spaceId = 300L, isPrimary = isPrimary
    )

    private fun org(id: Long, uuid: String, path: String) = OrganizationEntity(
        id = id, uuid = uuid, tenantId = 200L, name = "org-$id", path = path
    )

    // ========== findPrimaryOrgUuid ==========

    @Test
    fun `primary relation wins over first relation`() {
        // 无 spaceId → 走跨空间查询
        `when`(relationRepository.listRelationsByMembershipCrossSpace(77L)).thenReturn(
            listOf(relation(orgId = 11L), relation(orgId = 22L, isPrimary = true))
        )
        `when`(organizationRepository.findOrganizationById(22L)).thenReturn(org(22L, "org-b", "/root/b"))

        val uuid = resolver.findPrimaryOrgUuid(77L, null)

        assertEquals("org-b", uuid)
        verify(organizationRepository).findOrganizationById(22L)
    }

    @Test
    fun `falls back to first relation when none primary`() {
        `when`(relationRepository.listRelationsByMembershipCrossSpace(77L)).thenReturn(
            listOf(relation(orgId = 11L), relation(orgId = 22L))
        )
        `when`(organizationRepository.findOrganizationById(11L)).thenReturn(org(11L, "org-a", "/root/a"))

        assertEquals("org-a", resolver.findPrimaryOrgUuid(77L, null))
    }

    @Test
    fun `uses space scoped query when spaceId present`() {
        `when`(relationRepository.listRelationsByMembership(77L, 300L)).thenReturn(
            listOf(relation(orgId = 33L, isPrimary = true))
        )
        `when`(organizationRepository.findOrganizationById(33L)).thenReturn(org(33L, "org-c", "/root/c"))

        assertEquals("org-c", resolver.findPrimaryOrgUuid(77L, 300L))
        verify(relationRepository).listRelationsByMembership(77L, 300L)
    }

    @Test
    fun `returns null when no relations`() {
        `when`(relationRepository.listRelationsByMembershipCrossSpace(77L)).thenReturn(emptyList())

        assertNull(resolver.findPrimaryOrgUuid(77L, null))
        verifyNoInteractions(organizationRepository)
    }

    @Test
    fun `returns null when org record missing`() {
        `when`(relationRepository.listRelationsByMembershipCrossSpace(77L)).thenReturn(
            listOf(relation(orgId = 99L, isPrimary = true))
        )
        `when`(organizationRepository.findOrganizationById(99L)).thenReturn(null)

        assertNull(resolver.findPrimaryOrgUuid(77L, null), "组织已删 → 主组织解析为 null（上层降级 SELF）")
    }

    // ========== expandSubtreeUuids ==========

    @Test
    fun `expandSubtreeUuids includes self and descendants via materialized path`() {
        `when`(organizationRepository.findOrganizationByUuid("org-a")).thenReturn(org(1L, "org-a", "/root/a"))
        `when`(organizationRepository.listDescendants("/root/a", 1L)).thenReturn(
            listOf(org(2L, "org-a-1", "/root/a/1"), org(3L, "org-a-2", "/root/a/2"))
        )

        val uuids = resolver.expandSubtreeUuids("org-a")

        assertEquals(setOf("org-a", "org-a-1", "org-a-2"), uuids)
    }

    @Test
    fun `expandSubtreeUuids empty for missing org`() {
        `when`(organizationRepository.findOrganizationByUuid("org-x")).thenReturn(null)

        assertEquals(emptySet<String>(), resolver.expandSubtreeUuids("org-x"))
        verify(organizationRepository, never()).listDescendants(anyString(), anyLong())
    }

    @Test
    fun `expandSubtreeUuids empty when path blank`() {
        `when`(organizationRepository.findOrganizationByUuid("org-a")).thenReturn(org(1L, "org-a", path = ""))

        assertEquals(emptySet<String>(), resolver.expandSubtreeUuids("org-a"), "路径缺失 → 空集（上层降级 SELF）")
    }

    @Test
    fun `expandSubtreeUuids skips descendants without uuid`() {
        `when`(organizationRepository.findOrganizationByUuid("org-a")).thenReturn(org(1L, "org-a", "/root/a"))
        val childNoUuid = org(2L, uuid = "", "/root/a/1").apply { uuid = null }
        `when`(organizationRepository.listDescendants("/root/a", 1L)).thenReturn(
            listOf(childNoUuid, org(3L, "org-a-2", "/root/a/2"))
        )

        assertEquals(setOf("org-a", "org-a-2"), resolver.expandSubtreeUuids("org-a"))
    }
}
