package net.uiam.audit.service.impl

import net.uiam.audit.domain.entity.AuditLogEntity
import net.uiam.audit.domain.enums.AuditActionEnum
import net.uiam.audit.domain.enums.AuditResultEnum
import net.uiam.audit.domain.enums.AuditTypeEnum
import net.uiam.audit.domain.enums.RiskLevelEnum
import net.uiam.audit.service.AuditIdentifierResolver
import net.uiam.audit.service.AuditLogStats
import net.uiam.audit.service.AuditSubjectResolver
import net.uiam.audit.service.IAuditLogService
import net.uiam.core.context.UserContext
import tech.zhenbei.unilibs.rest.pagination.PageResult
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.common.util.id.UuidUtils
import org.jooq.Condition
import org.jooq.DSLContext
import org.jooq.Field
import org.jooq.Record
import org.jooq.SelectConditionStep
import org.jooq.SortField
import org.jooq.impl.DSL
import org.slf4j.LoggerFactory
import org.springframework.scheduling.annotation.Async
import org.springframework.stereotype.Service
import net.uiam.db.tables.SysLogs
import java.time.LocalDateTime

/**
 * 审计日志服务实现
 *
 * @author UIAM Team
 */
@Service
open class AuditLogServiceImpl(
    private val dsl: DSLContext,
    private val identifierResolver: AuditIdentifierResolver,
    private val snowflakeIdGenerator: SnowflakeIdGenerator,
    private val subjectResolver: AuditSubjectResolver
) : IAuditLogService {

    private val logger = LoggerFactory.getLogger(AuditLogServiceImpl::class.java)
    private val t = SysLogs.SYS_LOGS
    private val table = t
    private val allFields = t.fields()

    override fun save(auditLog: AuditLogEntity): AuditLogEntity {
        val generatedId = auditLog.id ?: snowflakeIdGenerator.nextId()
        val generatedUuid = auditLog.uuid ?: UuidUtils.generateV7()
        val createdAt = auditLog.createdAt ?: LocalDateTime.now()
        auditLog.id = generatedId
        auditLog.uuid = generatedUuid
        auditLog.createdAt = createdAt
        // sys_logs.subject_type 是 NOT NULL（默认 USER）：登录/MFA 等**匿名阶段**的审计
        // 无主体可解析，显式 set null 会直接违反约束（此前 /v1/login 的审计全部落库失败），
        // 这里按列语义兜底——发起登录尝试的是人类，归 USER
        auditLog.subjectType = auditLog.subjectType ?: net.uiam.audit.service.AuditSubjectResolver.SUBJECT_TYPE_USER

        dsl.insertInto(table)
            .set(t.ID, generatedId)
            .set(t.UUID, generatedUuid)
            .set(t.TENANT_CODE, auditLog.tenantCode)
            .set(t.AUDIT_TYPE, auditLog.auditType)
            .set(t.ACTION, auditLog.action)
            .set(t.MODULE, auditLog.module)
            .set(t.DESCRIPTION, auditLog.description)
            .set(t.USER_ID, auditLog.userId)
            .set(t.USERNAME, auditLog.username)
            .set(t.REAL_NAME, auditLog.realName)
            .set(t.SUBJECT_TYPE, auditLog.subjectType)
            .set(t.ON_BEHALF_OF_ID, auditLog.onBehalfOfId)
            .set(t.ON_BEHALF_OF_NAME, auditLog.onBehalfOfName)
            .set(t.ACT_CHAIN, auditLog.actChain)
            .set(t.TARGET_TYPE, auditLog.targetType)
            .set(t.TARGET_ID, auditLog.targetId)
            .set(t.TARGET_NAME, auditLog.targetName)
            .set(t.REQUEST_URL, auditLog.requestUrl)
            .set(t.REQUEST_METHOD, auditLog.requestMethod)
            .set(t.REQUEST_PARAMS, auditLog.requestParams)
            .set(t.REQUEST_BODY, auditLog.requestBody)
            .set(t.RESPONSE_CODE, auditLog.responseCode)
            .set(t.RESPONSE_MESSAGE, auditLog.responseMessage)
            .set(t.BEFORE_DATA, auditLog.beforeData)
            .set(t.AFTER_DATA, auditLog.afterData)
            .set(t.CHANGED_FIELDS, auditLog.changedFields)
            .set(t.CLIENT_IP, auditLog.clientIp)
            .set(t.USER_AGENT, auditLog.userAgent)
            .set(t.DEVICE_TYPE, auditLog.deviceType)
            .set(t.OS_NAME, auditLog.osName)
            .set(t.BROWSER_NAME, auditLog.browserName)
            .set(t.LOCATION, auditLog.location)
            .set(t.RESULT, auditLog.result)
            .set(t.ERROR_MESSAGE, auditLog.errorMessage)
            .set(t.DURATION, auditLog.duration)
            .set(t.RISK_LEVEL, auditLog.riskLevel)
            .set(t.SESSION_ID, auditLog.sessionId)
            .set(t.TRACE_ID, auditLog.traceId)
            .set(t.CREATED_AT, createdAt)
            .set(t.REMARK, auditLog.remark)
            .execute()

        return auditLog
    }

    @Async("auditLogExecutor")
    override fun saveAsync(auditLog: AuditLogEntity) {
        logger.info("Saving audit log async: module={}, action={}, description={}",
            auditLog.module, auditLog.action, auditLog.description)
        try {
            save(auditLog)
            logger.info("Audit log saved successfully: id={}", auditLog.id)
        } catch (e: Exception) {
            logger.error("Failed to save audit log asynchronously", e)
        }
    }

    override fun logAuthentication(
        action: AuditActionEnum,
        userId: Long?,
        username: String?,
        success: Boolean,
        clientIp: String?,
        userAgent: String?,
        errorMessage: String?
    ) {
        val auditLog = AuditLogEntity(
            tenantCode = UserContext.get()?.tenantCode,
            auditType = AuditTypeEnum.AUTHENTICATION.code,
            action = action.code,
            module = "认证管理",
            description = action.description,
            userId = userId,
            username = username,
            clientIp = clientIp,
            userAgent = userAgent,
            result = if (success) AuditResultEnum.SUCCESS.code else AuditResultEnum.FAILURE.code,
            errorMessage = errorMessage,
            riskLevel = if (success) RiskLevelEnum.LOW.code else RiskLevelEnum.MEDIUM.code
        )
        saveAsync(auditLog)
    }

    override fun logDataOperation(
        action: AuditActionEnum,
        module: String,
        targetType: String,
        targetId: Long?,
        targetName: String?,
        beforeData: String?,
        afterData: String?,
        description: String?
    ) {
        val currentUser = UserContext.get()
        val subject = subjectResolver.resolve()
        val auditLog = AuditLogEntity(
            tenantCode = currentUser?.tenantCode,
            auditType = AuditTypeEnum.DATA.code,
            action = action.code,
            module = module,
            description = description ?: "${action.description} $targetType",
            userId = subject?.actorMembershipId ?: currentUser?.userId,
            username = subject?.actorName ?: currentUser?.username,
            realName = subject?.actorName ?: currentUser?.username, // TODO: Add realName to UserContext
            subjectType = subject?.subjectType,
            onBehalfOfId = subject?.onBehalfOfId,
            onBehalfOfName = subject?.onBehalfOfName,
            actChain = subject?.actChainJson,
            targetType = targetType,
            targetId = targetId,
            targetName = targetName,
            beforeData = beforeData,
            afterData = afterData,
            result = AuditResultEnum.SUCCESS.code,
            riskLevel = when (action) {
                AuditActionEnum.DELETE, AuditActionEnum.BATCH_DELETE -> RiskLevelEnum.HIGH.code
                AuditActionEnum.UPDATE, AuditActionEnum.BATCH_UPDATE -> RiskLevelEnum.MEDIUM.code
                else -> RiskLevelEnum.LOW.code
            }
        )
        saveAsync(auditLog)
    }

    override fun logAuthorization(
        action: AuditActionEnum,
        targetUserId: Long,
        targetUsername: String,
        roleOrPermission: String,
        description: String?
    ) {
        val currentUser = UserContext.get()
        val subject = subjectResolver.resolve()
        val auditLog = AuditLogEntity(
            tenantCode = currentUser?.tenantCode,
            auditType = AuditTypeEnum.AUTHORIZATION.code,
            action = action.code,
            module = "权限管理",
            description = description ?: "${action.description}: $roleOrPermission",
            userId = subject?.actorMembershipId ?: currentUser?.userId,
            username = subject?.actorName ?: currentUser?.username,
            realName = subject?.actorName ?: currentUser?.username, // TODO: Add realName to UserContext
            subjectType = subject?.subjectType,
            onBehalfOfId = subject?.onBehalfOfId,
            onBehalfOfName = subject?.onBehalfOfName,
            actChain = subject?.actChainJson,
            targetType = "User",
            targetId = targetUserId,
            targetName = targetUsername,
            result = AuditResultEnum.SUCCESS.code,
            riskLevel = RiskLevelEnum.HIGH.code
        )
        saveAsync(auditLog)
    }

    override fun queryPage(
        tenantCode: String?,
        auditType: AuditTypeEnum?,
        action: AuditActionEnum?,
        module: String?,
        userId: String?,
        result: String?,
        keyword: String?,
        startTime: LocalDateTime?,
        endTime: LocalDateTime?,
        pageNum: Int,
        pageSize: Int
    ): PageResult<AuditLogEntity> {
        val resolvedUserId = userId?.let(identifierResolver::resolveUserInternalId)
        if (userId != null && resolvedUserId == null) {
            return PageResult.of(emptyList(), 0L, pageNum.toLong(), pageSize.toLong())
        }

        var condition: Condition = DSL.noCondition()
        tenantCode?.let { condition = condition.and(t.TENANT_CODE.eq(it)) }
        auditType?.let { condition = condition.and(t.AUDIT_TYPE.eq(it.code)) }
        action?.let { condition = condition.and(t.ACTION.eq(it.code)) }
        module?.let { condition = condition.and(t.MODULE.eq(it)) }
        resolvedUserId?.let { condition = condition.and(t.USER_ID.eq(it)) }
        result?.let { condition = condition.and(t.RESULT.eq(it)) }

        if (!keyword.isNullOrBlank()) {
            condition = condition.and(
                t.MODULE.like("%$keyword%")
                    .or(t.DESCRIPTION.like("%$keyword%"))
                    .or(t.USERNAME.like("%$keyword%"))
            )
        }

        if (startTime != null) {
            condition = condition.and(t.CREATED_AT.ge(startTime))
        }
        if (endTime != null) {
            condition = condition.and(t.CREATED_AT.le(endTime))
        }

        return pageByCondition(condition, listOf(t.CREATED_AT.desc()), pageNum, pageSize)
    }

    override fun queryPageByFilter(
        tenantCode: String?,
        extraCondition: Condition?,
        orderBy: Collection<SortField<*>>,
        pageNum: Int,
        pageSize: Int
    ): PageResult<AuditLogEntity> {
        var condition: Condition = DSL.noCondition()
        tenantCode?.let { condition = condition.and(t.TENANT_CODE.eq(it)) }
        extraCondition?.let { condition = condition.and(it) }
        return pageByCondition(condition, orderBy, pageNum, pageSize)
    }

    /** count + LIMIT/OFFSET 分页管线（queryPage / queryPageByFilter 共用）。 */
    private fun pageByCondition(
        condition: Condition,
        orderBy: Collection<SortField<*>>,
        pageNum: Int,
        pageSize: Int
    ): PageResult<AuditLogEntity> {
        val query = dsl.select(*allFields).from(table).where(condition)
        val total = dsl.fetchCount(query).toLong()
        val current = pageNum.toLong()
        val size = pageSize.toLong()
        val offset = if (current <= 1) 0L else (current - 1) * size
        val records = query
            .orderBy(orderBy)
            .limit(size.toInt())
            .offset(offset.toInt())
            .fetch(::mapRecord)

        return PageResult.of(records, total, current, size)
    }

    override fun findByTraceId(traceId: String): List<AuditLogEntity> {
        return dsl.select(*allFields)
            .from(table)
            .where(t.TRACE_ID.eq(traceId))
            .orderBy(t.CREATED_AT.asc())
            .fetch(::mapRecord)
    }

    override fun findLastSuccessfulLogins(tenantCode: String): Map<String, LocalDateTime> {
        if (tenantCode.isBlank()) return emptyMap()
        val lastAt = DSL.max(t.CREATED_AT)
        return dsl.select(t.USERNAME, lastAt)
            .from(table)
            .where(t.TENANT_CODE.eq(tenantCode))
            .and(t.ACTION.eq(AuditActionEnum.LOGIN.code))
            .and(t.RESULT.eq(AuditResultEnum.SUCCESS.code))
            .groupBy(t.USERNAME)
            .fetch { record ->
                val username = record.get(t.USERNAME)
                val maxAt = record.get(lastAt)
                if (username.isNullOrBlank() || maxAt == null) null else username to maxAt
            }
            .filterNotNull()
            .toMap()
    }

    override fun findRecentByUserId(userId: String, limit: Int): List<AuditLogEntity> {
        val resolvedUserId = identifierResolver.resolveUserInternalId(userId) ?: return emptyList()
        return dsl.select(*allFields)
            .from(table)
            .where(t.USER_ID.eq(resolvedUserId))
            .orderBy(t.CREATED_AT.desc())
            .limit(limit)
            .fetch(::mapRecord)
    }

    override fun getById(id: String): AuditLogEntity? {
        if (id.isBlank()) {
            return null
        }

        val byUuid = dsl.select(*allFields)
            .from(table)
            .where(t.UUID.eq(id))
            .limit(1)
            .fetchOne(::mapRecord)
        if (byUuid != null) {
            return byUuid
        }

        return id.toLongOrNull()?.let {
            dsl.select(*allFields)
                .from(table)
                .where(t.ID.eq(it))
                .limit(1)
                .fetchOne(::mapRecord)
        }
    }

    override fun getStatistics(tenantCode: String?): AuditLogStats {
        var baseQuery = dsl.select(*allFields).from(table).where(DSL.noCondition())
        baseQuery = applyEq(baseQuery, t.TENANT_CODE, tenantCode)

        val totalLogs = dsl.fetchCount(baseQuery).toLong()
        val successLogs = dsl.fetchCount(baseQuery.and(t.RESULT.eq("SUCCESS"))).toLong()
        val failureLogs = dsl.fetchCount(baseQuery.and(t.RESULT.eq("FAILURE"))).toLong()
        val todayStart = LocalDateTime.now().toLocalDate().atStartOfDay()
        val todayLogs = dsl.fetchCount(
            baseQuery.and(t.CREATED_AT.ge(todayStart))
        ).toLong()

        val durations = baseQuery.fetch(::mapRecord).mapNotNull { it.duration }
        val avgDuration = if (durations.isEmpty()) 0L else durations.average().toLong()

        return AuditLogStats(
            totalLogs = totalLogs,
            successLogs = successLogs,
            failureLogs = failureLogs,
            todayLogs = todayLogs,
            avgDuration = avgDuration
        )
    }

    private fun <T> applyEq(
        query: SelectConditionStep<Record>,
        field: Field<T>,
        value: T?
    ): SelectConditionStep<Record> {
        return if (value == null) query else query.and(field.eq(value))
    }

    private fun mapRecord(record: Record): AuditLogEntity {
        return AuditLogEntity(
            id = record.get(t.ID),
            uuid = record.get(t.UUID),
            tenantCode = record.get(t.TENANT_CODE),
            auditType = record.get(t.AUDIT_TYPE),
            action = record.get(t.ACTION),
            module = record.get(t.MODULE),
            description = record.get(t.DESCRIPTION),
            userId = record.get(t.USER_ID),
            username = record.get(t.USERNAME),
            realName = record.get(t.REAL_NAME),
            subjectType = record.get(t.SUBJECT_TYPE),
            onBehalfOfId = record.get(t.ON_BEHALF_OF_ID),
            onBehalfOfName = record.get(t.ON_BEHALF_OF_NAME),
            actChain = record.get(t.ACT_CHAIN),
            targetType = record.get(t.TARGET_TYPE),
            targetId = record.get(t.TARGET_ID),
            targetName = record.get(t.TARGET_NAME),
            requestUrl = record.get(t.REQUEST_URL),
            requestMethod = record.get(t.REQUEST_METHOD),
            requestParams = record.get(t.REQUEST_PARAMS),
            requestBody = record.get(t.REQUEST_BODY),
            responseCode = record.get(t.RESPONSE_CODE),
            responseMessage = record.get(t.RESPONSE_MESSAGE),
            beforeData = record.get(t.BEFORE_DATA),
            afterData = record.get(t.AFTER_DATA),
            changedFields = record.get(t.CHANGED_FIELDS),
            clientIp = record.get(t.CLIENT_IP),
            userAgent = record.get(t.USER_AGENT),
            deviceType = record.get(t.DEVICE_TYPE),
            osName = record.get(t.OS_NAME),
            browserName = record.get(t.BROWSER_NAME),
            location = record.get(t.LOCATION),
            result = record.get(t.RESULT),
            errorMessage = record.get(t.ERROR_MESSAGE),
            duration = record.get(t.DURATION),
            riskLevel = record.get(t.RISK_LEVEL),
            sessionId = record.get(t.SESSION_ID),
            traceId = record.get(t.TRACE_ID),
            createdAt = record.get(t.CREATED_AT),
            remark = record.get(t.REMARK)
        )
    }
}
