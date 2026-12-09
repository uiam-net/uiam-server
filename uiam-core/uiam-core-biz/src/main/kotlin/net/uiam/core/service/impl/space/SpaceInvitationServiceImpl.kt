package net.uiam.core.service.impl.space

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.domain.entity.SpaceInvitationEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.resp.SpaceInvitationResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceInvitationRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.space.ISpaceInvitationService
import java.time.OffsetDateTime
import java.util.UUID

@Service
class SpaceInvitationServiceImpl(
    private val spaceInvitationRepository: SpaceInvitationRepository,
    private val spaceRepository: SpaceRepository,
    private val tenantRepository: TenantRepository,
    private val membershipRepository: MembershipRepository
) : ISpaceInvitationService {

    @Transactional
    override fun createInvitation(
        spaceId: Long,
        tenantId: Long,
        memberType: String,
        email: String?,
        maxUses: Int,
        expiresAt: OffsetDateTime?,
        createdBy: Long?
    ): SpaceInvitationResp {
        val invitation = SpaceInvitationEntity(
            spaceId = spaceId,
            tenantId = tenantId,
            code = generateInvitationCode(),
            memberType = memberType,
            email = email,
            maxUses = maxUses,
            expiresAt = expiresAt,
            createdBy = createdBy,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        spaceInvitationRepository.insertSpaceInvitation(invitation)
        return invitation.toResp()
    }

    override fun getByCode(code: String): SpaceInvitationResp {
        return findValidInvitation(code).toResp()
    }

    @Transactional
    override fun useInvitation(code: String, email: String?): SpaceInvitationResp {
        val invitation = findValidInvitation(code)
        if (invitation.email != null && invitation.email != email) {
            throwError(ErrorCodeEnum.INVITATION_EMAIL_MISMATCH, "邀请邮箱不匹配")
        }
        invitation.usedCount++
        invitation.updatedAt = OffsetDateTime.now()
        spaceInvitationRepository.updateSpaceInvitation(invitation)
        return invitation.toResp()
    }

    override fun listBySpaceId(spaceId: Long): List<SpaceInvitationResp> {
        return spaceInvitationRepository.listSpaceInvitationsBySpaceId(spaceId).map { it.toResp() }
    }

    @Transactional
    override fun disableInvitation(id: String): SpaceInvitationResp {
        val invitation = spaceInvitationRepository.findSpaceInvitationByUuid(id)
            ?: throwError(ErrorCodeEnum.INVITATION_NOT_FOUND, "邀请不存在")
        invitation.status = 0
        invitation.updatedAt = OffsetDateTime.now()
        spaceInvitationRepository.updateSpaceInvitation(invitation)
        return invitation.toResp()
    }

    private fun findValidInvitation(code: String): SpaceInvitationEntity {
        val invitation = spaceInvitationRepository.findSpaceInvitationByCode(code)
            ?: throwError(ErrorCodeEnum.INVITATION_NOT_FOUND, "邀请不存在")
        if (!invitation.isValid()) {
            if (invitation.expiresAt != null && OffsetDateTime.now().isAfter(invitation.expiresAt)) {
                throwError(ErrorCodeEnum.INVITATION_EXPIRED, "邀请已过期")
            }
            if (invitation.maxUses > 0 && invitation.usedCount >= invitation.maxUses) {
                throwError(ErrorCodeEnum.INVITATION_MAX_USES_EXCEEDED, "邀请次数已用完")
            }
            throwError(ErrorCodeEnum.INVITATION_NOT_FOUND, "邀请已失效")
        }
        return invitation
    }

    private fun generateInvitationCode(): String {
        return UUID.randomUUID().toString().replace("-", "").substring(0, 16).uppercase()
    }

    private fun SpaceInvitationEntity.toResp(): SpaceInvitationResp {
        val invitationUuid = uuid ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "邀请UUID不存在: ${id ?: "unknown"}")
        val spaceUuid = spaceRepository.findSpaceById(spaceId)?.uuid
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "邀请关联的空间UUID不存在: $spaceId")
        val tenantUuid = tenantRepository.findTenantById(tenantId)?.uuid
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "邀请关联的租户UUID不存在: $tenantId")
        val createdByUuid = createdBy?.let(membershipRepository::findMembershipUuidById)

        return SpaceInvitationResp(
            id = invitationUuid,
            internalId = id,
            spaceId = spaceUuid,
            tenantId = tenantUuid,
            internalSpaceId = spaceId,
            internalTenantId = tenantId,
            code = code,
            memberType = memberType,
            email = email,
            maxUses = maxUses,
            usedCount = usedCount,
            status = status,
            expiresAt = expiresAt,
            createdBy = createdByUuid,
            internalCreatedBy = createdBy,
            createdAt = createdAt,
            updatedAt = updatedAt
        )
    }
}
