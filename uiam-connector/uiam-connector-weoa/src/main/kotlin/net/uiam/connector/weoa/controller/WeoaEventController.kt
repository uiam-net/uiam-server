package net.uiam.connector.weoa.controller

import org.springframework.http.MediaType
import org.springframework.web.bind.annotation.GetMapping
import org.springframework.web.bind.annotation.PathVariable
import org.springframework.web.bind.annotation.PostMapping
import org.springframework.web.bind.annotation.RequestBody
import org.springframework.web.bind.annotation.RequestMapping
import org.springframework.web.bind.annotation.RequestParam
import org.springframework.web.bind.annotation.RestController
import net.uiam.connector.weoa.service.WeoaEventService

/**
 * 微信公众号（weoa）服务器配置回调端点（task-8，spec §8 P1）
 *
 * 微信服务器无 JWT/签名以外的凭据，安全由微信"服务器配置"验签机制保证
 * （`/v1/connectors` 通配在 SecurityConfig permitAll 基线内）。
 *
 * 响应契约（微信要求）：**纯文本**——GET 验证原样返回 echostr；POST 接受返回
 * "success"（或空串），不是 JSON。非 success 应答会触发微信重推（服务端 Redis 去重兜底）。
 *
 * @author UIAM Team
 * @since 2026-09-07
 */
@RestController
@RequestMapping(
    "/v1/connectors/weoa/events",
    produces = [MediaType.TEXT_PLAIN_VALUE],
)
open class WeoaEventController(
    private val eventService: WeoaEventService,
) {

    /**
     * 微信服务器 URL 验证（启用服务器配置时微信发起的 GET）：
     * 验签（signature = sha1(token, timestamp, nonce)）通过后原样返回 echostr。
     *
     * @param spaceId 空间 uuid（回调 URL 携带，绑定空间级 connector 配置）
     */
    @GetMapping("/{spaceId}")
    open fun verify(
        @PathVariable("spaceId") spaceId: String,
        @RequestParam("signature") signature: String,
        @RequestParam("timestamp") timestamp: String,
        @RequestParam("nonce") nonce: String,
        @RequestParam("echostr") echostr: String,
    ): String = eventService.verify(spaceId, signature, timestamp, nonce, echostr)

    /**
     * 微信服务器事件/消息推送（POST，XML 报文，明文或加密模式）：
     * 白名单（subscribe/unsubscribe/text）→ MessageId 去重 → 身份解析/JIT → identity.* 事件。
     */
    @PostMapping("/{spaceId}")
    open fun receive(
        @PathVariable("spaceId") spaceId: String,
        @RequestParam("signature") signature: String,
        @RequestParam("timestamp") timestamp: String,
        @RequestParam("nonce") nonce: String,
        @RequestBody(required = false) body: String?,
    ): String = eventService.receive(spaceId, signature, timestamp, nonce, body)
}
