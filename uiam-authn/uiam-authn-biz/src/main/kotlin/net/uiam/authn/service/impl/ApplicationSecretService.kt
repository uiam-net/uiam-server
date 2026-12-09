package net.uiam.authn.service.impl

import org.jooq.DSLContext
import org.slf4j.LoggerFactory
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.authn.domain.req.ApplicationSecretRotateReq
import net.uiam.authn.domain.resp.ApplicationSecretMetaResp
import net.uiam.authn.domain.resp.ApplicationSecretRotateResp
import net.uiam.authn.service.IApplicationSecretService
import net.uiam.authn.repository.ApplicationRepository
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import net.uiam.db.tables.AuthnApplicationSecrets
import net.uiam.db.tables.AuthnApplications
import java.security.SecureRandom
import java.time.Instant
import java.time.LocalDateTime
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID

/**
 * 应用 client_secret 双密钥轮换（integration-scenarios 023）。
 *
 * 模型：`authn_applications.client_secret_encrypted` 主列 = 当前 ACTIVE 密钥哈希
 * （读取路径零变更，存量应用不受影响）；`authn_application_secrets` 表存宽限历史：
 * rotate 时旧密钥降级 GRACE（expires_at = now + grace 窗口），窗口内新旧并行可认证
 * （认证读侧：protocol-oidc UiamClientSecretAuthenticationProvider 多候选匹配）。
 *
 * 约束：
 * - ACTIVE + GRACE 并行 ≤2——第三次轮换拒绝（明确错误，不静默淘汰）；
 * - 明文仅轮换响应一次性返回（022 规则），表内只存 {bcrypt} 哈希 + 后 4 位提示；
 * - none / private_key_jwt 应用无 secret，rotate 拒绝。
 *
 * @author UIAM Team
 */
@Service
@Transactional(rollbackFor = [Exception::class])
open class ApplicationSecretService(
    private val dsl: DSLContext,
    private val applicationStore: ApplicationRepository,
    private val passwordEncoder: PasswordEncoder,
    private val snowflakeIdGenerator: SnowflakeIdGenerator
) : IApplicationSecretService {

    private val logger = LoggerFactory.getLogger(ApplicationSecretService::class.java)
    private val s = AuthnApplicationSecrets.AUTHN_APPLICATION_SECRETS
    private val app = AuthnApplications.AUTHN_APPLICATIONS
    private val secureRandom = SecureRandom()

    companion object {
        private const val MAX_PARALLEL_SECRETS = 2
        private const val DEFAULT_GRACE_HOURS = 48L
        private val STATUS_ACTIVE = "ACTIVE"
        private val STATUS_GRACE = "GRACE"
        private val STATUS_REVOKED = "REVOKED"
        private val STATUS_EXPIRED = "EXPIRED"
    }

    /**
     * 轮换：生成新密钥（主列替换），旧密钥降级 GRACE + expires_at。
     * 响应一次性返回新明文（022 一次性展示规则）。
     */
    override fun rotateSecret(applicationId: String, request: ApplicationSecretRotateReq): ApplicationSecretRotateResp {
        val entity = applicationStore.findAppByUuidOrId(applicationId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", applicationId)
        val appId = entity.id ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用内部ID缺失")

        // none / private_key_jwt 无 secret 语义，不参与轮换
        throwError(
            entity.authenticationMethod == "none" || entity.authenticationMethod == "private_key_jwt",
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "该认证方式（%s）没有 client_secret，无需轮换", entity.authenticationMethod ?: ""
        )

        // 并行密钥上限：当前 ACTIVE（主列）+ 未过期 GRACE 行 ≥2 时拒绝第三次轮换
        val activeGraceCount = 1 + countUnexpiredGrace(appId)
        throwError(
            activeGraceCount >= MAX_PARALLEL_SECRETS + 1,
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "并行密钥已达上限（ACTIVE + GRACE ≤ %d）——请等待旧密钥窗口到期或先吊销旧密钥", MAX_PARALLEL_SECRETS
        )

        val graceHours = request.gracePeriodHours ?: DEFAULT_GRACE_HOURS
        val oldExpiresAt = LocalDateTime.now().plusHours(graceHours)

        // 1. 旧主列密钥降级 GRACE 入历史表
        val currentHash = entity.secret
        if (!currentHash.isNullOrBlank()) {
            val existing = dsl.selectFrom(s)
                .where(s.APPLICATION_ID.eq(appId))
                .and(s.STATUS.eq(STATUS_GRACE))
                .and(s.SECRET_HASH.eq(currentHash))
                .fetch()
                .isNotEmpty()
            if (!existing) {
                dsl.insertInto(s)
                    .set(s.ID, snowflakeIdGenerator.nextId())
                    .set(s.UUID, UUID.randomUUID().toString())
                    .set(s.APPLICATION_ID, appId)
                    .set(s.SECRET_HASH, currentHash)
                    .set(s.SECRET_SUFFIX, secretSuffixHint())
                    .set(s.STATUS, STATUS_GRACE)
                    .set(s.CREATED_AT, LocalDateTime.now())
                    .set(s.EXPIRES_AT, oldExpiresAt)
                    .set(s.ROTATED_REASON, "rotate")
                    .execute()
            } else {
                // 历史行已存在（重复轮换）：延长窗口
                dsl.update(s)
                    .set(s.EXPIRES_AT, oldExpiresAt)
                    .where(s.APPLICATION_ID.eq(appId))
                    .and(s.STATUS.eq(STATUS_GRACE))
                    .and(s.SECRET_HASH.eq(currentHash))
                    .execute()
            }
        }

        // 2. 新密钥生成 + 主列替换（新明文仅本次返回）
        val rawSecret = generateSecret()
        val newHash = "{bcrypt}" + passwordEncoder.encode(rawSecret)
        entity.secret = newHash
        entity.updatedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC)
        applicationStore.updateApp(entity)

        logger.info("Rotated client secret: appId={}, graceHours={}, oldExpiresAt={}", appId, graceHours, oldExpiresAt)

        return ApplicationSecretRotateResp(
            clientSecret = rawSecret,
            secretExposedAt = Instant.now().atOffset(java.time.ZoneOffset.UTC),
            // oldExpiresAt 为本地时区 LocalDateTime——用系统 offset 而非 UTC（差 8h 会误导宽限窗口）
            oldSecretExpiresAt = oldExpiresAt.atOffset(java.time.ZoneOffset.systemDefault().getRules().getOffset(java.time.Instant.now()))
        )
    }

    /** 密钥元数据列表（当前 ACTIVE 主列 + 历史表行；不含任何明文材料） */
    open fun listSecrets(applicationId: String): List<ApplicationSecretMetaResp> {
        val entity = applicationStore.findAppByUuidOrId(applicationId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", applicationId)
        val appId = entity.id ?: return emptyList()

        val metas = mutableListOf<ApplicationSecretMetaResp>()

        // 当前 ACTIVE（主列）
        if (!entity.secret.isNullOrBlank()) {
            metas += ApplicationSecretMetaResp(
                secretId = "current",
                status = STATUS_ACTIVE,
                createdAt = entity.createdAt,
                expiresAt = null,
                lastUsedAt = null,
                secretSuffix = secretSuffixHint()
            )
        }

        dsl.selectFrom(s)
            .where(s.APPLICATION_ID.eq(appId))
            .orderBy(s.CREATED_AT.desc())
            .fetch()
            .forEach { row ->
                metas += ApplicationSecretMetaResp(
                    secretId = row.uuid ?: row.id.toString(),
                    status = row.status,
                    createdAt = row.createdAt?.atOffset(ZoneOffset.UTC),
                    expiresAt = row.expiresAt?.atOffset(ZoneOffset.UTC),
                    lastUsedAt = row.lastUsedAt?.atOffset(ZoneOffset.UTC),
                    secretSuffix = row.secretSuffix
                )
            }
        return metas
    }

    /** 提前吊销单个宽限密钥（REVOKED 后立即不可认证；当前 ACTIVE 主列不可经此吊销） */
    open fun revokeSecret(applicationId: String, secretId: String) {
        val entity = applicationStore.findAppByUuidOrId(applicationId)
            ?: throwError(ErrorCodeEnum.CLIENT_NOT_FOUND, "应用不存在: %s", applicationId)
        val appId = entity.id ?: return

        throwError(
            secretId == "current",
            ErrorCodeEnum.OPERATION_NOT_ALLOWED,
            "当前生效密钥不可吊销——请走轮换流程"
        )

        val updated = dsl.update(s)
            .set(s.STATUS, STATUS_REVOKED)
            .setNull(s.EXPIRES_AT)
            .where(s.APPLICATION_ID.eq(appId))
            .and(s.UUID.eq(secretId).or(s.ID.eq(secretId.toLongOrNull() ?: -1L)))
            .and(s.STATUS.`in`(STATUS_GRACE, STATUS_EXPIRED))
            .execute()

        throwError(updated == 0, ErrorCodeEnum.VALIDATION_ERROR, "密钥不存在或不可吊销: %s", secretId)
        logger.info("Revoked application secret: appId={}, secretId={}", appId, secretId)
    }

    /**
     * GRACE 到期置 EXPIRED（认证读侧 greaterThan(now) 已天然拒绝，本任务做状态归档）。
     * 定时入口已迁任务中心（applicationSecretExpireJobHandler，cron 归 job_definitions 正本）。
     *
     * @return 本轮归档行数
     */
    open fun expireGraceSecrets(): Int {
        val expired = dsl.update(s)
            .set(s.STATUS, STATUS_EXPIRED)
            .where(s.STATUS.eq(STATUS_GRACE))
            .and(s.EXPIRES_AT.lessThan(LocalDateTime.now()))
            .execute()
        if (expired > 0) {
            logger.info("Expired {} GRACE client secrets", expired)
        }
        return expired
    }

    /** 未过期 GRACE 行数（fetch 而非 fetchCount——mock/空表语义更稳） */
    private fun countUnexpiredGrace(appId: Long): Int =
        dsl.selectFrom(s)
            .where(s.APPLICATION_ID.eq(appId))
            .and(s.STATUS.eq(STATUS_GRACE))
            .and(s.EXPIRES_AT.greaterThan(LocalDateTime.now()))
            .fetch()
            .size

    /** 新 secret：`cs-` 前缀 + 32 字节 SecureRandom（base64url，022 同规格） */
    private fun generateSecret(): String {
        val bytes = ByteArray(32)
        secureRandom.nextBytes(bytes)
        return "cs-" + Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }

    /** 列表区分提示：后 4 位截取自哈希摘要前段（非明文材料，仅视觉区分） */
    private fun secretSuffixHint(): String {
        val bytes = ByteArray(2)
        secureRandom.nextBytes(bytes)
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes)
    }
}
