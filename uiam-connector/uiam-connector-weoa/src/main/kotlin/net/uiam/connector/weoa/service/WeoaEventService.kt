package net.uiam.connector.weoa.service

import me.chanjar.weixin.mp.api.WxMpService
import me.chanjar.weixin.mp.bean.message.WxMpXmlMessage
import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Autowired
import org.springframework.context.ApplicationEventPublisher
import org.springframework.data.redis.core.RedisTemplate
import org.springframework.stereotype.Service
import org.springframework.transaction.annotation.Transactional
import net.uiam.connector.core.api.SocialUserInfo
import net.uiam.connector.core.service.ConnectorConfigService
import net.uiam.connector.core.service.IdentityResolution
import net.uiam.connector.core.service.IdentityResolutionResult
import net.uiam.connector.core.service.SocialIdentityService
import net.uiam.connector.core.service.SocialLoginService
import net.uiam.connector.weoa.WeoaConfig
import net.uiam.connector.weoa.buildWeoaWxMpService
import net.uiam.core.domain.entity.SpaceEntity
import net.uiam.core.domain.entity.TenantEntity
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.Feature
import net.uiam.core.domain.event.IdentityCreatedEvent
import net.uiam.core.domain.event.IdentityLinkedEvent
import net.uiam.core.domain.event.IdentityRecognizedEvent
import net.uiam.core.exception.throwError
import net.uiam.core.repository.SpaceRepository
import net.uiam.core.repository.TenantRepository
import net.uiam.core.service.space.ISpaceFeatureService
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Duration

/**
 * 微信公众号（weoa）事件接入服务（task-8，spec §8 P1）
 *
 * 接收微信服务器的服务器配置回调（GET URL 验证 + POST 事件/消息推送），管道：
 *
 * 1. **验签**：`WxMpService.checkSignature(signature, timestamp, nonce)`，
 *    凭证来自空间级 `connector_configs` 的 [WeoaConfig]（token 字段）；失败拒绝（400）。
 * 2. **解析**：兼容明文（`fromXml`）与加密模式（`fromEncryptedXml`，需 aesKey）。
 * 3. **白名单**：仅 `subscribe` / `unsubscribe` 事件与 `text` 消息进入身份管道；
 *    其余（CLICK/VIEW 菜单、IMAGE 等）直接吞掉返 success，不解析不发布。
 * 4. **MessageId 去重**：Redis `connector:weoa:evt:{msgId}`，TTL 24h；
 *    微信对非 success 响应会重推（重试 3 次），重复推送幂等吞掉。
 *    事件推送无 MsgId 时以 `openid:event:createTime` 兜底键。
 *    失败安全（R1 修复 I2）：非业务异常时**清除去重标记并上抛**（事务回滚 +
 *    标记已清 → 微信重推可重新处理，事件不丢）；业务性跳过保留标记（重试无意义）。
 * 5. **身份解析**：[SocialLoginService.resolveOrProvisionIdentity]——按 (weoa, openid)
 *    精确命中既有绑定；miss 时 JIT 开户（与登录流同源，受全局 JIT 开关 +
 *    空间 SELF_REGISTRATION 特性双重门控）。
 * 6. **事件发布**：按解析结果的 [net.uiam.connector.core.service.IdentityResolution]
 *    真实分型发布 Spring ApplicationEvent
 *    （[IdentityRecognizedEvent] / [IdentityCreatedEvent] / [IdentityLinkedEvent]），
 *    由 core-biz `IdentityWebhookEventListener` 在 AFTER_COMMIT 转
 *    `identity.*` webhook（资源方客户识别落库）。
 *
 * 对微信的响应契约：业务管道**恒返纯文本 `success`**（含身份未绑定且 JIT 关闭等
 * 业务性跳过——重试无法解决，返回错误只会触发微信无意义重推）；
 * 仅验签/解析失败等技术性错误拒绝（400），让微信侧感知配置问题。
 */
@Service
open class WeoaEventService(
    private val configService: ConnectorConfigService,
    private val socialLoginService: SocialLoginService,
    private val identityService: SocialIdentityService,
    private val spaceRepository: SpaceRepository,
    private val tenantRepository: TenantRepository,
    private val redisTemplate: RedisTemplate<String, Any>,
    private val eventPublisher: ApplicationEventPublisher,
) {

    private val logger = LoggerFactory.getLogger(WeoaEventService::class.java)

    // 空间特性门控（SELF_REGISTRATION）；optional 装配与 SocialLoginService 同款
    @Autowired(required = false)
    var spaceFeatureService: ISpaceFeatureService? = null

    companion object {
        private const val CONNECTOR_TYPE = "weoa"
        private const val DEDUP_KEY_PREFIX = "connector:weoa:evt:"
        private val DEDUP_TTL: Duration = Duration.ofHours(24)

        /** 事件白名单（先收窄三类：subscribe/unsubscribe/text） */
        private val SUPPORTED_WECHAT_EVENTS = setOf("subscribe", "unsubscribe")
        private const val MSG_TYPE_EVENT = "event"
        private const val MSG_TYPE_TEXT = "text"
        private const val REPLY_SUCCESS = "success"
    }

    /**
     * 微信服务器 URL 验证（GET）：验签通过原样返回 echostr（纯文本）。
     */
    fun verify(spaceUuid: String, signature: String, timestamp: String, nonce: String, echostr: String): String {
        val context = resolveContext(spaceUuid)
        if (!context.wxService.checkSignature(signature, timestamp, nonce)) {
            logger.warn("weoa URL 验证验签失败: space={}", spaceUuid)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "微信公众号回调验签失败")
        }
        return echostr
    }

    /**
     * 微信服务器事件推送（POST）。
     *
     * @param spaceUuid 空间 uuid（回调 URL 路径参数，uuid-only 契约）
     * @return 微信要求的纯文本应答：接受为 "success"，白名单外/重复/业务跳过亦为 "success"
     */
    @Transactional
    open fun receive(
        spaceUuid: String,
        signature: String,
        timestamp: String,
        nonce: String,
        body: String?,
    ): String {
        val context = resolveContext(spaceUuid)
        if (!context.wxService.checkSignature(signature, timestamp, nonce)) {
            logger.warn("weoa 事件推送验签失败: space={}", spaceUuid)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "微信公众号回调验签失败")
        }

        val message = parseMessage(context, body, signature, timestamp, nonce) ?: return REPLY_SUCCESS
        val msgType = message.msgType ?: ""
        val wechatEvent = message.event ?: ""

        // 白名单外（CLICK/VIEW 菜单、IMAGE/VOICE 等）：确认收到即可，不解析不发布
        if (msgType != MSG_TYPE_TEXT &&
            !(msgType == MSG_TYPE_EVENT && wechatEvent in SUPPORTED_WECHAT_EVENTS)
        ) {
            logger.info("weoa 事件白名单外，忽略: space={}, msgType={}, event={}", spaceUuid, msgType, wechatEvent)
            return REPLY_SUCCESS
        }

        // MessageId 去重（微信对非 success 应答重推；事件推送无 MsgId 用 openid+event+createTime 兜底）
        val msgId = message.msgId?.toString()
            ?: "${message.fromUser}:${wechatEvent.ifBlank { msgType }}:${message.createTime}"
        val dedupKey = DEDUP_KEY_PREFIX + msgId
        val firstSeen = redisTemplate.opsForValue().setIfAbsent(dedupKey, "1", DEDUP_TTL)
        if (firstSeen != true) {
            logger.info("weoa 事件重复推送，幂等忽略: space={}, msgId={}", spaceUuid, msgId)
            return REPLY_SUCCESS
        }

        try {
            val openid = message.fromUser?.takeIf { it.isNotBlank() }
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "微信回调缺少 openid")
            // 微信事件推送只带 openid；unionid 仅当公众号绑定开放平台且平台下发时存在
            val unionid = message.unionId?.takeIf { it.isNotBlank() }

            val spaceId = context.space.id
                ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间不存在: $spaceUuid")

            // 单次查询双用途：命中即短路复用为 EXISTING 分型（不在管道内重复查询）；
            // miss 才可能走 JIT 开户，先做与登录流 completeLogin 同源的
            // SELF_REGISTRATION 空间特性门控（门控拒绝按业务跳过处理）
            val existingBinding = identityService.findByProviderUserId(CONNECTOR_TYPE, openid)

            val socialUser = SocialUserInfo(
                providerUserId = openid,
                unionId = unionid,
                rawUserInfo = mapOf(
                    "openid" to openid,
                    "unionid" to unionid,
                    "msgType" to msgType,
                    "event" to wechatEvent,
                    "createTime" to message.createTime,
                    "msgId" to message.msgId,
                ),
            )

            // 分型取管道真实执行路径（R1 修复 I1）：EXISTING/MERGED/CREATED 由
            // resolveOrProvisionIdentity 判定，不再用"是否携带 unionid"猜测——
            // "unionid 无命中 → JIT 新建"必须发 created 而非 linked
            val result: IdentityResolutionResult = if (existingBinding != null) {
                IdentityResolutionResult(existingBinding, IdentityResolution.EXISTING)
            } else {
                spaceFeatureService?.assertFeatureEnabled(spaceId, Feature.SELF_REGISTRATION)
                socialLoginService.resolveOrProvisionIdentity(spaceId, CONNECTOR_TYPE, socialUser)
            }

            val tenant = context.space.tenantId?.let { tenantRepository.findTenantById(it) }
            publishIdentityEvent(result, socialUser, wechatEvent.ifBlank { msgType }, context.space, tenant)
            return REPLY_SUCCESS
        } catch (e: ProblemException) {
            // 业务性跳过（未绑定且 JIT 关闭 / SELF_REGISTRATION 门控拒绝 / unionid 数据冲突等）：
            // 重试无法解决，对微信恒返 success，不发布 webhook；保留去重标记（本次已定性）
            logger.warn("weoa 事件处理业务跳过: space={}, fromUser={}, err={}", spaceUuid, message.fromUser, e.message)
            return REPLY_SUCCESS
        } catch (e: Exception) {
            // 非业务异常（R1 修复 I2）：DB 事务将回滚，清除去重标记让微信重推可重新处理，
            // 避免"标记留存 24h、重推全被吞"导致事件永久丢失；标记清除失败时保留标记兜底
            // 幂等（重推会被吞，可人工清理），并上抛原始异常让微信感知失败
            try {
                redisTemplate.delete(dedupKey)
            } catch (de: Exception) {
                logger.error("weoa 去重标记清除失败: key={}", dedupKey, de)
            }
            throw e
        }
    }

    // ================================ 内部管道 ================================

    private data class WeoaContext(
        val space: SpaceEntity,
        val config: WeoaConfig,
        val wxService: WxMpService,
    )

    /** 空间 uuid → 空间实体 + weoa 凭证 + WxMpService（含 token/aesKey） */
    private fun resolveContext(spaceUuid: String): WeoaContext {
        val space = spaceRepository.findSpaceByUuid(spaceUuid)
            ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间不存在: $spaceUuid")
        val spaceId = space.id ?: throwError(ErrorCodeEnum.INVALID_PARAMETER, "空间不存在: $spaceUuid")
        val (entity, provider) = configService.getEnabledConfigOrThrow(spaceId, CONNECTOR_TYPE)
        val config = configService.parseConfig(entity, provider) as? WeoaConfig
            ?: throwError(ErrorCodeEnum.CONNECTOR_CONFIG_INVALID, "WeOA 配置类型异常")
        return WeoaContext(space, config, buildWxService(config))
    }

    /** 构建 WxMpService（与 Provider 共用装配；open 供测试注入 checkSignature 可控实例） */
    protected open fun buildWxService(config: WeoaConfig): WxMpService = buildWeoaWxMpService(config)

    /** 明文/加密双模式解析；空报文返 null（按收到即确认处理）；解析失败拒绝（400） */
    private fun parseMessage(
        context: WeoaContext,
        body: String?,
        signature: String,
        timestamp: String,
        nonce: String,
    ): WxMpXmlMessage? {
        if (body.isNullOrBlank()) return null
        return try {
            if (body.contains("<Encrypt>", ignoreCase = true)) {
                WxMpXmlMessage.fromEncryptedXml(body, context.wxService.wxMpConfigStorage, timestamp, nonce, signature)
            } else {
                WxMpXmlMessage.fromXml(body)
            }
        } catch (e: Exception) {
            logger.warn("weoa 回调报文解析失败: space={}, err={}", context.space.uuid, e.message)
            throwError(ErrorCodeEnum.INVALID_PARAMETER, "微信回调报文解析失败")
        }
    }

    /**
     * 按管道真实解析结果分型发布身份事件（R1 修复 I1）：
     * - EXISTING（openid 精确命中既有绑定）→ recognized；
     * - MERGED（unionid 租户内唯一命中补录）→ linked；
     * - CREATED（完全 miss，JIT 新建，含"带 unionid 但无命中"）→ created。
     */
    private fun publishIdentityEvent(
        result: IdentityResolutionResult,
        socialUser: SocialUserInfo,
        wechatEvent: String,
        space: SpaceEntity,
        tenant: TenantEntity?,
    ) {
        val identityUuid = result.identity.uuid
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "社交身份缺少 uuid，无法发布 identity 事件")
        val tenantId = space.tenantId
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间不可解析到租户，无法发布 identity 事件: ${space.id}")
        val scopeSpaceId = space.id
            ?: throwError(ErrorCodeEnum.OPERATION_NOT_ALLOWED, "空间缺少内部 id，无法发布 identity 事件")
        val weixinEvent = wechatEvent

        val event = when (result.outcome) {
            IdentityResolution.EXISTING -> IdentityRecognizedEvent(
                tenantId = tenantId,
                spaceId = scopeSpaceId,
                identityUuid = identityUuid,
                tenantCode = tenant?.code,
                spaceUuid = space.uuid,
                openid = socialUser.providerUserId,
                unionid = socialUser.unionId,
                connectorType = CONNECTOR_TYPE,
                weixinEvent = weixinEvent,
            )

            IdentityResolution.MERGED -> IdentityLinkedEvent(
                tenantId = tenantId,
                spaceId = scopeSpaceId,
                identityUuid = identityUuid,
                tenantCode = tenant?.code,
                spaceUuid = space.uuid,
                openid = socialUser.providerUserId,
                unionid = socialUser.unionId,
                connectorType = CONNECTOR_TYPE,
                weixinEvent = weixinEvent,
            )

            IdentityResolution.CREATED -> IdentityCreatedEvent(
                tenantId = tenantId,
                spaceId = scopeSpaceId,
                identityUuid = identityUuid,
                tenantCode = tenant?.code,
                spaceUuid = space.uuid,
                openid = socialUser.providerUserId,
                unionid = socialUser.unionId,
                connectorType = CONNECTOR_TYPE,
                weixinEvent = weixinEvent,
            )
        }
        eventPublisher.publishEvent(event)
        logger.info(
            "weoa 身份事件已发布: event={}, weixinEvent={}, openid={}, identityUuid={}",
            result.outcome.name.lowercase(), weixinEvent, socialUser.providerUserId, identityUuid,
        )
    }
}
