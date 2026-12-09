package net.uiam.agent.security

import org.springframework.stereotype.Component
import net.uiam.agent.domain.entity.AgentIdentityEntity
import net.uiam.agent.domain.model.AgentBoundary
import net.uiam.agent.repository.AgentIdentityRepository
import net.uiam.agent.repository.AgentTemplateRepository
import net.uiam.authz.service.AgentRagGuardInfo
import net.uiam.authz.service.AgentRagGuardSpi

/**
 * 为 RAG Pre/Post-filter 实时提供 Agent 生命周期与模板/实例密级天花板。
 */
@Component
open class AgentRagGuardSpiImpl(
    private val agentIdentityRepository: AgentIdentityRepository,
    private val agentTemplateRepository: AgentTemplateRepository
) : AgentRagGuardSpi {

    override fun resolve(tenantId: Long, agentUuid: String): AgentRagGuardInfo? {
        val agent = agentIdentityRepository.findByUuid(agentUuid.trim()) ?: return null
        if (agent.tenantId != tenantId) return AgentRagGuardInfo(active = false)
        val lifecycle = agent.lifecycleStatus?.takeIf { it.isNotBlank() } ?: AgentIdentityEntity.LIFECYCLE_ACTIVE
        val template = agent.templateId?.let(agentTemplateRepository::findById)
        val merged = AgentBoundary.mergeTighter(
            AgentBoundary.fromJson(template?.boundary),
            AgentBoundary.fromJson(agent.boundaryOverride)
        )
        return AgentRagGuardInfo(
            active = lifecycle == AgentIdentityEntity.LIFECYCLE_ACTIVE,
            maxDataClassification = merged.maxDataClassification,
            spaceId = agent.spaceId
        )
    }
}
