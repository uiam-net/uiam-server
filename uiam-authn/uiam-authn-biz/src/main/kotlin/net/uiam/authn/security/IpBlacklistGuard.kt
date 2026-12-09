package net.uiam.authn.security

import org.slf4j.LoggerFactory
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Service
import net.uiam.authn.domain.event.IpBlacklistHitEvent
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError
import net.uiam.core.repository.IpRuleRepository
import java.time.OffsetDateTime

/**
 * IP 黑名单登录守卫（ip-blacklist-enforcement P6）
 *
 * 账密登录入口消费 `sys_ip_rules`：白名单命中放行（与 priority 无关的标准语义），
 * 黑名单命中拒绝（IP_BLOCKED）并发布 [IpBlacklistHitEvent]（audit 侧落告警）。
 *
 * 规则集 = 系统级(0) + 判定时已知租户级（listActiveRules：启用、未删、priority 升序），
 * 过期规则在内存侧跳过。规则加载失败时放行（可用性优先，与告警写入失败不影响登录一致）；
 * clientIp 缺失/无法解析时放行（无法评估）。
 *
 * @author UIAM Team
 * @since 2026-09-10
 */
@Service
open class IpBlacklistGuard(
    private val ipRuleRepository: IpRuleRepository,
    private val eventPublisher: ApplicationEventPublisher
) {

    private val logger = LoggerFactory.getLogger(IpBlacklistGuard::class.java)

    companion object {
        private const val RULE_TYPE_BLACKLIST = "blacklist"
        private const val RULE_TYPE_WHITELIST = "whitelist"
    }

    open fun ensureAllowed(clientIp: String?, userAgent: String?, tenantId: Long?, identifier: String?) {
        if (clientIp.isNullOrBlank()) return
        val rules = try {
            ipRuleRepository.listActiveRules(tenantId ?: 0L, 0L, null)
        } catch (e: Exception) {
            logger.warn("加载 IP 规则失败，放行: clientIp={}", clientIp)
            return
        }

        val now = OffsetDateTime.now()
        val active = rules.filterNot { rule ->
            rule.expireAt != null && rule.expireAt!!.isBefore(now)
        }

        val whitelisted = active.any {
            it.ruleType == RULE_TYPE_WHITELIST && IpRuleMatcher.matches(clientIp, it.ipOrCidr)
        }
        if (whitelisted) return

        val hit = active.firstOrNull {
            it.ruleType == RULE_TYPE_BLACKLIST && IpRuleMatcher.matches(clientIp, it.ipOrCidr)
        } ?: return

        runCatching {
            eventPublisher.publishEvent(
                IpBlacklistHitEvent(
                    identifier = identifier,
                    tenantId = tenantId,
                    clientIp = clientIp,
                    userAgent = userAgent,
                    matchedRule = hit.ipOrCidr.orEmpty(),
                    ruleName = hit.name
                )
            )
        }.onFailure { logger.warn("发布 IP 黑名单命中事件失败: {}", it.message) }

        logger.warn("登录来源 IP 命中黑名单: clientIp={}, rule={}, identifier={}", clientIp, hit.ipOrCidr, identifier)
        throwError(ErrorCodeEnum.IP_BLOCKED)
    }
}
