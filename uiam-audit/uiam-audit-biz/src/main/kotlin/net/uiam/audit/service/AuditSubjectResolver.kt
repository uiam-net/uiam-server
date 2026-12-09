package net.uiam.audit.service

import org.springframework.security.core.context.SecurityContextHolder
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken
import org.springframework.beans.factory.annotation.Qualifier
import org.springframework.stereotype.Component
import tools.jackson.databind.ObjectMapper

/**
 * 审计双主体解析器：从当前请求的 JWT claims 解析"实际执行者"与"名义人"。
 *
 * 审计的 user_id/username/real_name 三元组统一表示**实际执行者**（actor）：
 *
 * - 人类 token（无 act，principal_type 非 machine/client）：actor = 用户本人，名义人为空。
 * - 机器 token（principal_type=machine/client，client_credentials）：actor = SA membership
 *   （membership_id claim + sub=clientId），名义人为空——数字员工自己操作。
 * - 委托 token（RFC 8693 token exchange，带 act claim）：actor = agent（act.sub = clientId），
 *   名义人 = user_id claim / sub（被代表的用户），act 原样序列化保留完整多跳链。
 *
 * 名义人（以谁的名义）单独落 on_behalf_of_* 列，多跳委托链落 act_chain 列。
 *
 * @author UIAM Team
 */
@Component
class AuditSubjectResolver(
    @Qualifier("internalJsonMapper")
    private val objectMapper: ObjectMapper
) {

    /**
     * 解析结果。字段与 sys_logs 的双主体审计列一一对应。
     *
     * @param subjectType 操作主体类型：USER / MACHINE（MACHINE 含委托 token，实际执行者是 agent）
     * @param actorMembershipId 实际执行者 membership 内部 ID（委托 token 的 act.sub 是 clientId，此处为 null）
     * @param actorName 实际执行者名：人类 username / 机器与 agent 的 clientId
     * @param onBehalfOfId 名义人 membership 内部 ID（仅委托 token 有值）
     * @param onBehalfOfName 名义人用户名（委托 token 的 sub）
     * @param actChainJson 委托链 JSON（RFC 8693 act 嵌套：agent3→agent2→agent1→user）
     */
    data class ResolvedAuditSubject(
        val subjectType: String,
        val actorMembershipId: Long?,
        val actorName: String?,
        val onBehalfOfId: Long?,
        val onBehalfOfName: String?,
        val actChainJson: String?
    )

    fun resolve(): ResolvedAuditSubject? {
        val authentication = SecurityContextHolder.getContext().authentication ?: return null
        if (authentication !is JwtAuthenticationToken) {
            return null
        }
        val claims = authentication.token.claims
        val sub = claims["sub"]?.toString()
        val userId = claims["user_id"]?.toString()?.toLongOrNull()
        val act = claims["act"] as? Map<*, *>

        return when {
            // 委托 token：agent 代表用户操作。actor=agent，名义人=用户本人
            act != null -> ResolvedAuditSubject(
                subjectType = SUBJECT_TYPE_MACHINE,
                actorMembershipId = null,
                actorName = act["sub"]?.toString(),
                onBehalfOfId = userId,
                onBehalfOfName = sub,
                actChainJson = serializeActChain(act)
            )

            // 机器 token：数字员工/服务账号自己操作
            isMachinePrincipal(claims["principal_type"]?.toString()) -> ResolvedAuditSubject(
                subjectType = SUBJECT_TYPE_MACHINE,
                actorMembershipId = claims["membership_id"]?.toString()?.toLongOrNull(),
                actorName = sub,
                onBehalfOfId = null,
                onBehalfOfName = null,
                actChainJson = null
            )

            // 人类 token
            else -> ResolvedAuditSubject(
                subjectType = SUBJECT_TYPE_USER,
                actorMembershipId = userId,
                actorName = sub,
                onBehalfOfId = null,
                onBehalfOfName = null,
                actChainJson = null
            )
        }
    }

    private fun isMachinePrincipal(principalType: String?): Boolean {
        return principalType != null && principalType in MACHINE_PRINCIPAL_TYPES
    }

    private fun serializeActChain(act: Map<*, *>): String? {
        return try {
            objectMapper.writeValueAsString(act)
        } catch (e: Exception) {
            // 序列化失败不阻塞审计主流程，链路信息降级为缺失
            null
        }
    }

    companion object {
        const val SUBJECT_TYPE_USER = "USER"
        const val SUBJECT_TYPE_MACHINE = "MACHINE"

        /**
         * JwtTokenCustomizer 对 client_credentials 签发的机器 principal_type。
         * P6（spec K.1.3）增 "agent"：登记行存在时机器 token 升级为 agent 主体，
         * 审计侧 agent 与 machine 同样按实际执行者（SA membership）落 MACHINE。
         */
        private val MACHINE_PRINCIPAL_TYPES = setOf("machine", "client", "agent")
    }
}
