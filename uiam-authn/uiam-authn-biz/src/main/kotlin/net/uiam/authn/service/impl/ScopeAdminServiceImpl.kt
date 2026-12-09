package net.uiam.authn.service.impl

import org.slf4j.LoggerFactory
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.entity.ScopeEntity
import net.uiam.authn.domain.req.ScopeCreateReq
import net.uiam.authn.domain.req.ScopeUpdateReq
import net.uiam.authn.domain.resp.ScopeResp
import net.uiam.authn.repository.ScopeRepository
import net.uiam.authn.search.ScopeRsqlFilterAdapter
import net.uiam.authn.service.IScopeAdminService
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.rest.pagination.PageResult
import java.time.Instant
import java.time.OffsetDateTime

/**
 * Scope 目录管理实现（integration-scenarios 038/054）。
 *
 * 治理规则：
 * - 注册/更新/启停只作用于当前租户命名空间；平台预置（tenant 0）对租户只读；
 * - code 冲突（含平台预置与本租户已有值）→ 400，杜绝命名冲突与语义漂移；
 * - 停用（DISABLED）后应用注册/更新引用该 scope 被拒（存量应用不动——
 *   停用语义是"新引用不可用"，是否强制回收存量由资源侧 enforcement 决定）。
 *
 * @author UIAM Team
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ScopeAdminServiceImpl(
    private val scopeRepository: ScopeRepository
) : IScopeAdminService {

    private val logger = LoggerFactory.getLogger(ScopeAdminServiceImpl::class.java)

    override fun create(tenantId: Long, request: ScopeCreateReq): ScopeResp {
        val existing = scopeRepository.findByCode(request.code, tenantId)
        throwError(
            existing != null,
            ErrorCodeEnum.VALIDATION_ERROR,
            "scope 已存在（%s）——平台预置或本租户已注册，不可重复注册", request.code
        )

        val now = Instant.now().atOffset(OffsetDateTime.now().offset)
        val entity = ScopeEntity(
            tenantId = tenantId,
            code = request.code,
            name = request.name,
            description = request.description,
            status = ScopeEntity.STATUS_ENABLED,
            createdAt = now,
            updatedAt = now
        )
        scopeRepository.insert(entity)
        logger.info("Scope registered: tenantId={}, code={}", tenantId, request.code)
        return entity.toResp()
    }

    override fun update(tenantId: Long, uuid: String, request: ScopeUpdateReq): ScopeResp {
        val entity = loadMutable(tenantId, uuid)
        request.name?.let { entity.name = it }
        request.description?.let { entity.description = it }
        entity.updatedAt = Instant.now().atOffset(OffsetDateTime.now().offset)
        scopeRepository.update(entity)
        return entity.toResp()
    }

    override fun deactivate(tenantId: Long, uuid: String): ScopeResp = setStatus(tenantId, uuid, ScopeEntity.STATUS_DISABLED)

    override fun activate(tenantId: Long, uuid: String): ScopeResp = setStatus(tenantId, uuid, ScopeEntity.STATUS_ENABLED)

    override fun get(tenantId: Long, uuid: String): ScopeResp? =
        scopeRepository.findByUuid(uuid, tenantId)?.toResp()

    override fun page(
        tenantId: Long,
        q: String?,
        filter: String?,
        sort: String?,
        pageNum: Long,
        pageSize: Long
    ): PageResult<ScopeResp> {
        val extra = listOfNotNull(
            ScopeRsqlFilterAdapter.parse(filter),
            ScopeRsqlFilterAdapter.keyword(q)
        ).reduceOrNull { acc, next -> acc.and(next) }
        return scopeRepository.pageByFilter(tenantId, extra, ScopeRsqlFilterAdapter.sort(sort), pageNum, pageSize)
            .let { page ->
                PageResult.of(page.data.map { it.toResp() }, page.pagination.total, page.pagination.page, page.pagination.size)
            }
    }

    private fun setStatus(tenantId: Long, uuid: String, status: Int): ScopeResp {
        val entity = loadMutable(tenantId, uuid)
        entity.status = status
        entity.updatedAt = Instant.now().atOffset(OffsetDateTime.now().offset)
        scopeRepository.update(entity)
        logger.info("Scope status changed: uuid={}, code={}, status={}", uuid, entity.code, status)
        return entity.toResp()
    }

    /** 加载且必须是本租户自建（平台预置只读，不可更新/启停） */
    private fun loadMutable(tenantId: Long, uuid: String): ScopeEntity {
        val entity = scopeRepository.findByUuid(uuid, tenantId)
            ?: throwError(ErrorCodeEnum.VALIDATION_ERROR, "scope 不存在: %s", uuid)
        throwError(
            entity.tenantId == ScopeEntity.PLATFORM_TENANT_ID,
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "平台预置 scope 只读（%s）——如需定制请注册租户自建 scope", entity.code ?: ""
        )
        return entity
    }

    private fun ScopeEntity.toResp(): ScopeResp = ScopeResp(
        uuid = uuid ?: "",
        code = code ?: "",
        name = name ?: "",
        description = description,
        platform = tenantId == ScopeEntity.PLATFORM_TENANT_ID,
        status = if (status == ScopeEntity.STATUS_ENABLED) "ENABLED" else "DISABLED",
        createdAt = createdAt ?: OffsetDateTime.now(),
        updatedAt = updatedAt ?: OffsetDateTime.now()
    )
}
