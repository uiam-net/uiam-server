package net.uiam.authn.service.impl

import net.uiam.authn.domain.entity.PasswordHistoryEntity
import net.uiam.authn.repository.PasswordHistoryRepository
import net.uiam.core.context.RequestContext
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import org.springframework.security.crypto.password.PasswordEncoder
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional

/**
 * 密码历史 Service
 *
 * 用途：在用户修改/重置密码时，校验新密码是否与最近 N 条历史密码重复；
 * 若重复则拒绝，避免用户在密码间来回切换绕过"定期改密"策略。
 *
 * 默认保留 5 条历史（可通过 [SystemConfig] 的 security.password_history_count 调整）。
 *
 * @author UIAM Team
 */
@Service
open class PasswordHistoryServiceImpl(
    private val repository: PasswordHistoryRepository,
    private val passwordEncoder: PasswordEncoder
) {

    /**
     * 校验新密码是否与历史重复。
     * @param plainOrEncoded 新密码：可以是明文（会用 encoder.matches 比对），也可以是已编码值
     * @param historyCount 检查最近多少条（默认 5）
     * @return true 表示与历史重复
     */
    open fun isReused(plainPassword: String, identityId: Long, historyCount: Int = 5): Boolean {
        val histories = repository.listRecent(identityId, historyCount)
        return histories.any { it.passwordHash != null && passwordEncoder.matches(plainPassword, it.passwordHash) }
    }

    /**
     * 校验，重复则抛 [ErrorCodeEnum.PASSWORD_HISTORY_VIOLATION]。
     */
    open fun validateNotReused(plainPassword: String, identityId: Long, historyCount: Int = 5) {
        throwError(isReused(plainPassword, identityId, historyCount),
            ErrorCodeEnum.PASSWORD_HISTORY_VIOLATION, "新密码与历史密码重复")
    }

    /**
     * 记录一次密码变更。
     * @param encodedHash 已编码的密码哈希（与凭证表存同样的值）
     */
    @Transactional
    open fun record(
        identityId: Long,
        encodedHash: String,
        credentialId: Long? = null,
        changeReason: String = "change",
        changedIp: String? = null,
        keepCount: Int = 5,
        algorithm: String = "bcrypt"
    ) {
        val entity = PasswordHistoryEntity(
            tenantId = RequestContext.getTenantId() ?: 0L,
            identityId = identityId,
            credentialId = credentialId,
            passwordHash = encodedHash,
            algorithm = algorithm,
            changedBy = RequestContext.getUserId()?.toString(),
            changedIp = changedIp,
            changeReason = changeReason
        )
        repository.insert(entity)
        // 修剪：仅保留最近 keepCount 条
        if (keepCount > 0) repository.trim(identityId, keepCount)
    }

    /** 查询用户密码历史（不含哈希敏感信息，仅元数据） */
    open fun list(identityId: Long): List<PasswordHistoryEntity> = repository.listAll(identityId)
}
