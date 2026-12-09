package net.uiam.authz.service.impl

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.ObjectProvider
import org.springframework.scheduling.annotation.Scheduled
import org.springframework.stereotype.Component
import net.uiam.authz.repository.AccessRequestRepository
import net.uiam.authz.service.IRoleService
import java.time.LocalDateTime
import java.time.ZoneOffset

/**
 * 岗位级 JIT 限时提权到期自动回收任务（ADR-4）。
 *
 * 定期扫描 `authz_subject_roles.expires_at <= now` 的临时授权，删除绑定并驱逐用户权限缓存，
 * 同步回写 `authz_access_requests.revoked_at`。
 */
@Component
open class JitRoleExpirationScheduler(
    private val roleService: IRoleService,
    private val accessRequestRepositoryProvider: ObjectProvider<AccessRequestRepository>? = null
) {
    private val logger = LoggerFactory.getLogger(JitRoleExpirationScheduler::class.java)

    @Scheduled(
        fixedDelayString = "\${uiam.authz.jit-sweep-interval-ms:60000}",
        initialDelay = 15000
    )
    open fun sweepExpiredJitRoles() {
        runCatching {
            roleService.revokeExpiredSubjectRoles()
            accessRequestRepositoryProvider?.ifAvailable?.markExpiredJitRevoked(LocalDateTime.now(ZoneOffset.UTC))
        }.onFailure { logger.warn("JIT 临时角色到期回收扫描异常: {}", it.message) }
    }
}
