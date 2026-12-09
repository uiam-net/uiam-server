package net.uiam.core.service.identity.impl

import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.entity.IdentityEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.req.IdentityCreateReq
import net.uiam.core.domain.resp.IdentityResp
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IdentityRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentityBaseService
import net.uiam.core.service.identity.IIdentityInternalService
import java.time.OffsetDateTime

@Service
class IdentityBaseServiceImpl(
    private val identityRepository: IdentityRepository,
    private val membershipRepository: MembershipRepository,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    // 018：identity 级禁用级联断流（撤销实现在 authn-biz，经 authn-api 注入；
    // 可空以便裁剪部署，缺失时禁用照常、仅少断流动作）
    private val subjectTokenRevocationService: net.uiam.authn.service.ISubjectTokenRevocationService? = null,
    private val membershipStatusGuard: net.uiam.core.service.security.MembershipStatusGuard? = null,
    private val eventPublisher: org.springframework.context.ApplicationEventPublisher? = null
) : IIdentityBaseService, IIdentityInternalService {

    private fun requireUuid(entity: IdentityEntity): String {
        return entity.uuid ?: throw IllegalStateException("Identity UUID 为空: ${entity.id ?: "unknown"}")
    }

    private fun resolveTenantUuid(tenantId: Long?): String? {
        return tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
    }

    private fun resolveSpaceUuid(spaceId: Long?): String? {
        return spaceId?.let { spaceRepository.findSpaceById(it)?.uuid }
    }

    private fun resolveIdentityUuid(identityId: Long?): String? {
        return identityId?.let { identityRepository.findIdentityById(it)?.uuid }
    }

    private fun toResp(entity: IdentityEntity): IdentityResp {
        return IdentityResp(
            id = requireUuid(entity),
            internalId = entity.id,
            name = entity.name,
            displayName = entity.displayName,
            primaryEmail = entity.primaryEmail,
            primaryPhone = entity.primaryPhone,
            avatarUrl = entity.avatarUrl,
            status = entity.status,
            source = entity.source,
            externalId = entity.externalId,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    private fun toMembershipResp(entity: MembershipEntity): MembershipResp {
        return MembershipResp(
            id = entity.uuid ?: throw IllegalStateException("Membership UUID 为空: ${entity.id ?: "unknown"}"),
            internalId = entity.id,
            tenantId = resolveTenantUuid(entity.tenantId),
            internalTenantId = entity.tenantId,
            spaceId = resolveSpaceUuid(entity.spaceId),
            internalSpaceId = entity.spaceId,
            username = entity.username,
            memberType = entity.memberType,
            status = entity.status,
            isPrimary = entity.isPrimary,
            externalId = entity.externalId,
            identityId = resolveIdentityUuid(entity.identityId),
            internalIdentityId = entity.identityId,
            positionName = entity.positionName,
            positionCode = entity.positionCode,
            contractStart = entity.contractStart,
            contractEnd = entity.contractEnd,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    override fun getById(id: Long): IdentityResp? {
        return identityRepository.findIdentityById(id)?.let(::toResp)
    }

    override fun getByUuid(uuid: String): IdentityResp? {
        return identityRepository.findIdentityByUuid(uuid)?.let(::toResp)
    }

    @Transactional
    override fun create(request: IdentityCreateReq): IdentityResp {
        // D1：identity 必须归属租户，不再回落 tenant_id=0 共享池
        val tenantId = RequestContext.getTenantId()
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "缺少租户上下文，无法创建 Identity（identity 必须归属租户）")
        val email = request.primaryEmail
        if (!email.isNullOrBlank() && getByEmail(tenantId, email) != null) {
            throwError(ErrorCodeEnum.IDENTITY_ALREADY_EXISTS, "该邮箱已存在")
        }

        val phone = request.primaryPhone
        if (!phone.isNullOrBlank() && getByPhone(tenantId, phone) != null) {
            throwError(ErrorCodeEnum.IDENTITY_ALREADY_EXISTS, "该手机号已存在")
        }

        val entity = IdentityEntity(
            tenantId = tenantId,
            name = request.name,
            displayName = request.displayName ?: request.name,
            primaryEmail = request.primaryEmail,
            primaryPhone = request.primaryPhone,
            avatarUrl = request.avatarUrl,
            source = request.source ?: IdentityEntity.SOURCE_MANUAL,
            externalId = request.externalId,
            status = IdentityEntity.STATUS_ACTIVE,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        identityRepository.insertIdentity(entity)
        return toResp(entity)
    }

    @Transactional
    override fun update(
        id: Long,
        name: String?,
        displayName: String?,
        primaryEmail: String?,
        primaryPhone: String?
    ): IdentityResp {
        val entity = identityRepository.findIdentityById(id)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $id")

        if (entity.isDeleted()) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "Identity 已删除")
        }

        name?.let { entity.name = it }
        displayName?.let { entity.displayName = it }

        // D1：identity 必须归属租户；新基线 tenant_id NOT NULL，DB 行恒有值，0 兜底已死
        val tenantId = entity.tenantId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "Identity 缺少租户归属: $id")

        if (primaryEmail != null && primaryEmail != entity.primaryEmail) {
            val emailValue = primaryEmail
            if (emailValue.isNotBlank()) {
                val existing = getByEmail(tenantId, emailValue)
                if (existing != null && existing.id != id) {
                    throwError(ErrorCodeEnum.IDENTITY_ALREADY_EXISTS, "该邮箱已被其他 Identity 使用")
                }
            }
            entity.primaryEmail = emailValue.ifBlank { null }
        }

        if (primaryPhone != null && primaryPhone != entity.primaryPhone) {
            val phoneValue = primaryPhone
            if (phoneValue.isNotBlank()) {
                val existing = getByPhone(tenantId, phoneValue)
                if (existing != null && existing.id != id) {
                    throwError(ErrorCodeEnum.IDENTITY_ALREADY_EXISTS, "该手机号已被其他 Identity 使用")
                }
            }
            entity.primaryPhone = phoneValue.ifBlank { null }
        }

        entity.updatedAt = OffsetDateTime.now()
        identityRepository.updateIdentity(entity)
        return toResp(entity)
    }

    @Transactional
    override fun updateByUuid(
        uuid: String,
        name: String?,
        displayName: String?,
        primaryEmail: String?,
        primaryPhone: String?
    ): IdentityResp {
        val entity = getEntityByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid")

        val internalId = entity.id
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid")

        return update(internalId, name, displayName, primaryEmail, primaryPhone)
    }

    @Transactional
    override fun disable(id: Long) {
        disableWithMemberships(id)
    }

    @Transactional
    override fun disableByUuid(uuid: String) {
        val entity = getEntityByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid")
        disable(entity.id ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid"))
    }

    override fun listMemberships(identityId: Long): List<MembershipResp> {
        return membershipRepository.listMembershipsByIdentity(identityId).map(::toMembershipResp)
    }

    override fun listMembershipsByUuid(uuid: String): List<MembershipResp> {
        val entity = getEntityByUuid(uuid)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid")
        val internalId = entity.id
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $uuid")
        return listMemberships(internalId)
    }

    override fun getEntityById(id: Long): IdentityEntity? {
        return identityRepository.findIdentityById(id)
    }

    override fun getEntityByUuid(uuid: String): IdentityEntity? {
        return identityRepository.findIdentityByUuid(uuid)
    }

    override fun getByEmail(tenantId: Long, email: String): IdentityEntity? {
        return identityRepository.findIdentityByTenantAndEmail(tenantId, email)
    }

    override fun getByPhone(tenantId: Long, phone: String): IdentityEntity? {
        return identityRepository.findIdentityByTenantAndPhone(tenantId, phone)
    }

    override fun getByExternalId(tenantId: Long, externalId: String): IdentityEntity? {
        return identityRepository.findIdentityByTenantAndExternalId(tenantId, externalId)
    }

    @Transactional
    override fun getOrCreate(
        tenantId: Long,
        name: String?,
        email: String?,
        phone: String?,
        displayName: String?
    ): IdentityEntity {
        if (!email.isNullOrBlank()) {
            getByEmail(tenantId, email)?.let { return it }
        }

        if (!phone.isNullOrBlank()) {
            getByPhone(tenantId, phone)?.let { return it }
        }

        val entity = IdentityEntity(
            tenantId = tenantId,
            name = name,
            displayName = displayName ?: name,
            primaryEmail = email,
            primaryPhone = phone,
            status = IdentityEntity.STATUS_ACTIVE,
            source = IdentityEntity.SOURCE_MANUAL,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        identityRepository.insertIdentity(entity)
        return entity
    }

    @Transactional
    override fun disableWithMemberships(identityId: Long, excludePosition: Boolean) {
        val identity = identityRepository.findIdentityById(identityId) ?: return
        identity.status = IdentityEntity.STATUS_DISABLED
        identity.updatedAt = OffsetDateTime.now()
        identityRepository.updateIdentity(identity)

        val memberships = membershipRepository.listActiveMembershipsByIdentity(identityId)
        memberships.forEach { membership ->
            if (excludePosition && membership.isPosition()) {
                return@forEach
            }
            membership.status = MembershipEntity.STATUS_DISABLED
            membership.updatedAt = OffsetDateTime.now()
            membershipRepository.updateMembership(membership)

            // 018：identity 级禁用同样断流（删授权记录 + jti 拉黑）+ 发状态变更事件
            //（此前直改仓储行，webhook 事件与 token 撤销全部脱节）
            publishMembershipUpdated(membership)
            runCatching {
                subjectTokenRevocationService?.revokeMembershipTokens(
                    tenantId = membership.tenantId ?: 0L,
                    membershipId = membership.id ?: -1L,
                    username = membership.username,
                    membershipUuid = membership.uuid
                )
            }.onFailure {
                org.slf4j.LoggerFactory.getLogger(javaClass)
                    .warn("revoke tokens on identity disable failed: membershipId={} err={}", membership.id, it.message)
            }
            membershipStatusGuard?.evict(membership.id ?: -1L)
        }
    }

    /** 与 MembershipBaseServiceImpl 同款 MembershipUpdatedEvent（status from→to） */
    private fun publishMembershipUpdated(membership: MembershipEntity) {
        val publisher = eventPublisher ?: return
        val tenantId = membership.tenantId ?: return
        val membershipId = membership.id ?: return
        runCatching {
            publisher.publishEvent(
                net.uiam.core.domain.event.MembershipUpdatedEvent(
                    membershipId = membershipId,
                    membershipUuid = membership.uuid ?: return,
                    tenantId = tenantId,
                    spaceId = membership.spaceId ?: 0L,
                    tenantCode = tenantRepository.findTenantById(tenantId)?.code,
                    username = membership.username ?: "",
                    changes = mapOf("status" to mapOf("from" to 1, "to" to 0))
                )
            )
        }
    }
}
