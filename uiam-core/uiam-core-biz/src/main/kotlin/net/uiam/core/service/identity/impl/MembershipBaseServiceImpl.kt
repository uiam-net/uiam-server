package net.uiam.core.service.identity.impl

import net.uiam.core.domain.enums.bridge.BridgeEntityType
import net.uiam.core.bridge.ISourceManagedGuard
import net.uiam.core.domain.entity.AccountTransferEntity
import net.uiam.core.domain.entity.MembershipEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.event.MembershipCreatedEvent
import net.uiam.core.domain.event.MembershipUpdatedEvent
import net.uiam.core.domain.resp.MembershipResp
import net.uiam.core.exception.throwError
import net.uiam.core.repository.AccountTransferRepository
import net.uiam.core.repository.MembershipRepository
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.identity.IIdentityInternalService
import net.uiam.core.service.identity.IMembershipBaseService
import net.uiam.core.service.identity.IMembershipInternalService
import net.uiam.core.service.space.ISpaceQuotaService
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import java.time.OffsetDateTime

@Service
class MembershipBaseServiceImpl(
    private val membershipRepository: MembershipRepository,
    private val accountTransferRepository: AccountTransferRepository,
    private val identityInternalService: IIdentityInternalService,
    private val tenantRepository: TenantRepository,
    private val spaceRepository: SpaceRepository,
    private val spaceQuotaService: ISpaceQuotaService,
    private val eventPublisher: ApplicationEventPublisher,
    // 018：membership 状态变更的断流配套；可空以便裁剪部署与单测构造
    private val membershipStatusGuard: net.uiam.core.service.security.MembershipStatusGuard? = null,
    private val subjectTokenRevocationService: net.uiam.authn.service.ISubjectTokenRevocationService? = null,
    // legacy ERP sidecar bridge：源端托管成员对管理面写只读；可空以便裁剪部署与单测构造
    private val sourceManagedGuard: ISourceManagedGuard? = null
) : IMembershipBaseService, IMembershipInternalService {

    private fun requireUuid(entity: MembershipEntity): String {
        return entity.uuid ?: throw IllegalStateException("Membership UUID 为空: ${entity.id ?: "unknown"}")
    }

    private fun resolveTenantUuid(tenantId: Long?): String? {
        return tenantId?.let { tenantRepository.findTenantById(it)?.uuid }
    }

    private fun resolveSpaceUuid(spaceId: Long?): String? {
        return spaceId?.let { spaceRepository.findSpaceById(it)?.uuid }
    }

    private fun resolveIdentityUuid(identityId: Long?): String? {
        return identityId?.let { identityInternalService.getEntityById(it)?.uuid }
    }

    private fun findEntityByIdentifier(identifier: String): MembershipEntity? {
        if (identifier.isBlank()) {
            return null
        }
        membershipRepository.findMembershipByUuid(identifier)?.let { return it }
        val internalId = identifier.toLongOrNull() ?: return null
        return membershipRepository.findMembershipById(internalId)
    }

    private fun toResp(entity: MembershipEntity): MembershipResp {
        return MembershipResp(
            id = requireUuid(entity),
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
            displayName = entity.displayName,
            email = entity.email,
            phone = entity.phone,
            avatarUrl = entity.avatarUrl,
            contractStart = entity.contractStart,
            contractEnd = entity.contractEnd,
            createdAt = entity.createdAt,
            updatedAt = entity.updatedAt
        )
    }

    override fun getById(id: Long): MembershipResp? {
        return membershipRepository.findMembershipById(id)?.let(::toResp)
    }

    override fun getByUuid(uuid: String): MembershipResp? {
        return membershipRepository.findMembershipByUuid(uuid)?.let(::toResp)
    }

    override fun getByTenantAndUsername(tenantId: Long, username: String): MembershipResp? {
        return membershipRepository.findMembershipByTenantAndUsername(tenantId, username)?.let(::toResp)
    }

    override fun getByUsername(username: String): MembershipResp? {
        return membershipRepository.findMembershipByUsername(username)?.let(::toResp)
    }

    override fun listByTenantId(tenantId: Long): List<MembershipResp> {
        return membershipRepository.listMembershipsByTenant(tenantId).map(::toResp)
    }

    @Transactional
    override fun update(id: Long, memberType: String?, status: Int?): MembershipResp {
        val existing = membershipRepository.findMembershipById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员关系不存在: $id")

        // legacy ERP sidecar bridge：源端托管成员只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOf(id))

        if (existing.isDeleted()) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "成员关系已删除")
        }

        val oldMemberType = existing.memberType
        val oldStatus = existing.status
        memberType?.let { existing.memberType = it }
        status?.let { existing.status = it }
        existing.updatedAt = OffsetDateTime.now()
        membershipRepository.updateMembership(existing)
        publishMembershipUpdated(existing, oldMemberType, oldStatus, memberType, status)

        // 018：状态变化时断流——禁用/删除删授权记录+拉黑 jti；恢复清状态缓存即时放行
        if (oldStatus != null && status != null && oldStatus != status) {
            membershipStatusGuard?.evict(id)
            if (status != MembershipEntity.STATUS_ACTIVE) {
                runCatching {
                    subjectTokenRevocationService?.revokeMembershipTokens(
                        tenantId = existing.tenantId ?: 0L,
                        membershipId = id,
                        username = existing.username,
                        membershipUuid = existing.uuid
                    )
                }.onFailure {
                    org.slf4j.LoggerFactory.getLogger(javaClass)
                        .warn("revoke tokens on membership status change failed: id={} err={}", id, it.message)
                }
            }
        }
        return toResp(existing)
    }

    @Transactional
    override fun updateByUuid(uuid: String, memberType: String?, status: Int?): MembershipResp {
        val existing = membershipRepository.findMembershipByUuid(uuid)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员关系不存在: $uuid")
        return update(
            existing.id ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员关系不存在: $uuid"),
            memberType,
            status
        )
    }

    @Transactional
    override fun delete(id: Long) {
        val membership = membershipRepository.findMembershipById(id)
            ?: throwError(ErrorCodeEnum.RESOURCE_NOT_FOUND, "成员关系不存在: $id")

        // legacy ERP sidecar bridge：源端托管成员只读（同步管线自身经 BridgeSyncContext 放行）
        sourceManagedGuard?.assertWritable(BridgeEntityType.USER, listOf(id))

        membership.deletedAt = OffsetDateTime.now()
        membership.updatedAt = membership.deletedAt
        membershipRepository.updateMembership(membership)
    }

    @Transactional
    override fun setAsPrimary(membershipId: String) {
        val membership = findEntityByIdentifier(membershipId)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "无效的成员关系标识")

        if (membership.isDeleted()) {
            throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "成员关系已删除")
        }
        if (membership.tenantId == null) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "成员关系数据不完整")
        }

        membership.isPrimary = true
        membership.updatedAt = OffsetDateTime.now()
        membershipRepository.updateMembership(membership)
    }

    @Transactional
    override fun createWithProfile(
        tenantId: Long,
        spaceId: Long,
        username: String,
        email: String?,
        phone: String?,
        displayName: String?,
        memberType: String,
        externalId: String?
    ): MembershipEntity {
        if (username.isBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "用户名不能为空")
        }
        validateMembershipUniqueness(tenantId, username, email, phone)

        if (!spaceQuotaService.canCreateUser(tenantId, spaceId)) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "用户数量已达上限")
        }

        val identity = identityInternalService.getOrCreate(
            tenantId = tenantId,
            name = displayName,
            email = email,
            phone = phone,
            displayName = displayName
        )

        val membership = MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            email = email,
            phone = phone,
            displayName = displayName,
            memberType = memberType,
            externalId = externalId,
            identityId = identity.id,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        membershipRepository.insertMembership(membership)
        publishMembershipCreated(membership, "createWithProfile")
        return membership
    }

    @Transactional
    override fun createWithIdentity(
        tenantId: Long,
        spaceId: Long,
        username: String,
        identityId: Long,
        memberType: String,
        externalId: String?
    ): MembershipEntity {
        if (username.isBlank()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "用户名不能为空")
        }
        validateMembershipUniqueness(tenantId, username, null, null)
        if (!spaceQuotaService.canCreateUser(tenantId, spaceId)) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "用户数量已达上限")
        }
        val membership = MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            memberType = memberType,
            externalId = externalId,
            identityId = identityId,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        membershipRepository.insertMembership(membership)
        publishMembershipCreated(membership, "createWithIdentity")
        return membership
    }

    override fun getByTenantAndEmail(tenantId: Long, email: String): MembershipEntity? {
        return membershipRepository.findMembershipByTenantAndEmail(tenantId, email)
    }

    override fun getByTenantAndPhone(tenantId: Long, phone: String): MembershipEntity? {
        return membershipRepository.findMembershipByTenantAndPhone(tenantId, phone)
    }

    override fun getByExternalId(tenantId: Long, externalId: String): MembershipEntity? {
        return membershipRepository.findMembershipByTenantAndExternalId(tenantId, externalId)
    }

    override fun getByIdentifierInTenant(tenantId: Long, identifier: String): MembershipEntity? {
        return membershipRepository.findMembershipByTenantAndUsername(tenantId, identifier)
            ?: membershipRepository.findMembershipByTenantAndEmail(tenantId, identifier)
            ?: membershipRepository.findMembershipByTenantAndPhone(tenantId, identifier)
    }

    override fun getByIdentifierInSpace(tenantId: Long, spaceId: Long, identifier: String): MembershipEntity? {
        return membershipRepository.findMembershipByTenantSpaceAndUsername(tenantId, spaceId, identifier)
            ?: membershipRepository.findMembershipByTenantSpaceAndEmail(tenantId, spaceId, identifier)
            ?: membershipRepository.findMembershipByTenantSpaceAndPhone(tenantId, spaceId, identifier)
    }

    @Transactional
    override fun createPositionAccount(
        tenantId: Long,
        spaceId: Long,
        username: String,
        positionName: String,
        positionCode: String?,
        displayName: String?,
        identityId: Long
    ): MembershipEntity {
        val identity = identityInternalService.getEntityById(identityId)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "Identity 不存在: $identityId")
        if (identity.tenantId != null && identity.tenantId != tenantId) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "Identity 不属于当前租户")
        }

        if (membershipRepository.findMembershipByTenantAndUsername(tenantId, username) != null) {
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "用户名已被使用: $username")
        }
        if (!spaceQuotaService.canCreateUser(tenantId, spaceId)) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "用户数量已达上限")
        }

        val membership = MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            displayName = displayName ?: positionName,
            memberType = MembershipEntity.MEMBER_TYPE_POSITION,
            identityId = identityId,
            positionName = positionName,
            positionCode = positionCode,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        membershipRepository.insertMembership(membership)
        publishMembershipCreated(membership, "createPositionAccount")
        return membership
    }

    @Transactional
    override fun transferPositionAccount(
        membershipId: Long,
        toIdentityId: Long,
        transferReason: String?,
        operatedBy: Long?
    ) {
        val membership = membershipRepository.findMembershipById(membershipId)
            ?: throwError(ErrorCodeEnum.MEMBERSHIP_NOT_FOUND, "Membership 不存在: $membershipId")

        if (!membership.isPosition()) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "仅岗位账号支持转移操作")
        }

        val fromIdentityId = membership.identityId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "岗位账号未关联 Identity")

        val targetIdentity = identityInternalService.getEntityById(toIdentityId)
            ?: throwError(ErrorCodeEnum.IDENTITY_NOT_FOUND, "目标 Identity 不存在: $toIdentityId")
        val membershipTenantId = membership.tenantId
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "岗位账号缺少租户信息")
        if (targetIdentity.tenantId != null && targetIdentity.tenantId != membershipTenantId) {
            throwError(ErrorCodeEnum.VALIDATION_ERROR, "目标 Identity 不属于当前租户")
        }

        val transfer = AccountTransferEntity(
            membershipId = membershipId,
            fromIdentityId = fromIdentityId,
            toIdentityId = toIdentityId,
            transferReason = transferReason,
            operatedBy = operatedBy,
            createdAt = OffsetDateTime.now()
        )
        accountTransferRepository.insertAccountTransfer(transfer)

        membership.identityId = toIdentityId
        membership.updatedAt = OffsetDateTime.now()
        membershipRepository.updateMembership(membership)
    }

    @Transactional
    override fun createExternalMember(
        tenantId: Long,
        spaceId: Long,
        username: String,
        email: String?,
        phone: String?,
        displayName: String?,
        contractStart: OffsetDateTime?,
        contractEnd: OffsetDateTime?
    ): MembershipEntity {
        if (membershipRepository.findMembershipByTenantAndUsername(tenantId, username) != null) {
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "用户名已被使用: $username")
        }
        if (!spaceQuotaService.canCreateUser(tenantId, spaceId)) {
            throwError(ErrorCodeEnum.QUOTA_EXCEEDED, "用户数量已达上限")
        }

        val identity = identityInternalService.getOrCreate(
            tenantId = tenantId,
            name = displayName,
            email = email,
            phone = phone,
            displayName = displayName
        )

        val membership = MembershipEntity(
            tenantId = tenantId,
            spaceId = spaceId,
            username = username,
            email = email,
            phone = phone,
            displayName = displayName,
            memberType = MembershipEntity.MEMBER_TYPE_EXTERNAL,
            identityId = identity.id,
            contractStart = contractStart,
            contractEnd = contractEnd,
            status = MembershipEntity.STATUS_ACTIVE,
            isPrimary = false,
            createdAt = OffsetDateTime.now(),
            updatedAt = OffsetDateTime.now()
        )
        membershipRepository.insertMembership(membership)
        publishMembershipCreated(membership, "createExternalMember")
        return membership
    }

    @Transactional
    override fun disableExpiredExternalMembers(): List<Long> {
        val now = OffsetDateTime.now()
        val expired = membershipRepository.listExpiredExternalMemberships(now)
        val disabledIds = mutableListOf<Long>()
        expired.forEach { membership ->
            membership.status = MembershipEntity.STATUS_DISABLED
            membership.updatedAt = OffsetDateTime.now()
            membershipRepository.updateMembership(membership)
            membership.id?.let(disabledIds::add)
        }
        return disabledIds
    }

    private fun validateMembershipUniqueness(tenantId: Long, username: String, email: String?, phone: String?) {
        if (membershipRepository.findMembershipByTenantAndUsername(tenantId, username) != null) {
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "该用户名已被使用")
        }
        if (!email.isNullOrBlank() && membershipRepository.findMembershipByTenantAndEmail(tenantId, email) != null) {
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "该邮箱已被使用")
        }
        if (!phone.isNullOrBlank() && membershipRepository.findMembershipByTenantAndPhone(tenantId, phone) != null) {
            throwError(ErrorCodeEnum.MEMBERSHIP_ALREADY_EXISTS, "该手机号已被使用")
        }
    }

    /**
     * 发布 MembershipCreatedEvent。由 WebhookEventListener 异步消费推送 `user.created`。
     * 自带 tenant/space scope，不依赖 RequestContext ThreadLocal。
     */
    private fun publishMembershipCreated(entity: MembershipEntity, source: String) {
        val tenantId = entity.tenantId ?: return
        val tenantCode = tenantRepository.findTenantById(tenantId)?.code
        eventPublisher.publishEvent(
            MembershipCreatedEvent(
                membershipId = entity.id ?: return,
                membershipUuid = entity.uuid ?: return,
                tenantId = tenantId,
                spaceId = entity.spaceId ?: 0L,
                tenantCode = tenantCode,
                identityId = entity.identityId ?: 0L,
                username = entity.username ?: "",
                memberType = entity.memberType ?: "",
                source = source
            )
        )
    }

    /**
     * 发布 MembershipUpdatedEvent。由 WebhookEventListener 异步消费推送 `user.updated`。
     */
    private fun publishMembershipUpdated(
        entity: MembershipEntity,
        oldMemberType: String?,
        oldStatus: Int?,
        newMemberType: String?,
        newStatus: Int?
    ) {
        val tenantId = entity.tenantId ?: return
        val changes = buildMap {
            if (newMemberType != null && newMemberType != oldMemberType) {
                put("memberType", mapOf("from" to oldMemberType, "to" to newMemberType))
            }
            if (newStatus != null && newStatus != oldStatus) {
                put("status", mapOf("from" to oldStatus, "to" to newStatus))
            }
        }
        if (changes.isEmpty()) return  // 无变化不发事件
        val tenantCode = tenantRepository.findTenantById(tenantId)?.code
        eventPublisher.publishEvent(
            MembershipUpdatedEvent(
                membershipId = entity.id ?: return,
                membershipUuid = entity.uuid ?: return,
                tenantId = tenantId,
                spaceId = entity.spaceId ?: 0L,
                tenantCode = tenantCode,
                username = entity.username ?: "",
                changes = changes
            )
        )
    }
}
