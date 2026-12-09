package net.uiam.bridge.tunnel

import org.slf4j.LoggerFactory
import org.springframework.beans.factory.annotation.Value
import org.springframework.context.ApplicationEventPublisher
import org.springframework.stereotype.Component
import org.springframework.web.socket.CloseStatus
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.domain.enums.bridge.BridgeTunnelStatus
import net.uiam.core.exception.businessProblem
import net.uiam.core.repository.IdentitySourceRepository
import tech.zhenbei.unilibs.rest.problem.ProblemException
import tools.jackson.databind.json.JsonMapper
import java.time.Clock
import java.time.Duration
import java.time.Instant
import java.time.OffsetDateTime
import java.time.ZoneId
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.CompletionException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.TimeUnit

/**
 * Sidecar 反向隧道 Hub（legacy ERP sidecar bridge）。
 *
 * 并发模型（全部无锁并发结构，无全局锁）：
 * - `sessions: ConcurrentHashMap<sourceUuid, SessionEntry>` — 本节点持有的会话簿记；
 *   顶替语义靠「先 put 新条目再关旧连接 + [onClose] 连接同一性（`!==`）守卫」实现，
 *   被顶替旧连接的迟到 close 是 no-op，不会把新会话翻成 offline；
 * - `pending: ConcurrentHashMap<frameId, PendingRequest>` — rpc_request 挂起 future；
 *   完成即摘除，超时由 `orTimeout` 负责（超时/离线统一 identity_source_unreachable）；
 * - `replyToByFrameId: ConcurrentHashMap<frameId, ForwardedReply>` — 跨节点 rpc_request 的
 *   回程记忆（会话持有节点据此把应答路由回发起节点的收件箱）；条目带
 *   [FORWARDED_REPLY_RETENTION] 保留期（过期记录在读取时丢弃 + 对账周期清扫 +
 *   会话顶替/关闭时按源整体丢弃），不会无界增长。
 *
 * 跨节点消息流：发起节点 `routeToSource`（源 topic，信封带 replyToNode）→
 * 持有节点 sink 投递本地连接并记住 replyTo → Sidecar 应答 → 持有节点
 * `routeToNode(replyTo)`（节点收件箱）→ 发起节点 sink 完成挂起 future。
 * 新节点接管源时向旧持有者收件箱投 close 控制帧；各节点 close/对账回写 offline
 * 前都查 presence，绝不翻转他节点正在呈现的源。
 *
 * 心跳：入站帧一律刷新内存时刻 + presence TTL，DB `last_heartbeat_at` 按
 * [HEARTBEAT_PERSIST_INTERVAL] 节流（登录爆发不产生每响应一行的热点行锁）。
 * 失败语义：`request` 只产生三种结果——payload、`ProblemException(identity_source_unreachable)`
 * （离线/超时/路由失败）、`BridgeTunnelRemoteException`（adapter `ok:false` 原样透传，绝不误报不可达）；
 * 超出 [maxFrameSizeBytes] 的请求帧（Task 11）以 `ProblemException(validation_error)` 失败完成
 * future——不注册 pending、不写连接，`request` 对尺寸问题从不抛出。
 * bookkeeping 失败（presence、状态落库、路由、事件发布）一律 catch-and-log，绝不撕掉已建立的
 * 会话；`pingCycle` 会话间互相隔离。日志只落 source/method/frameId/nodeId 与异常类名——
 * 任何帧文本与载荷（含明文口令）严禁入日志。
 *
 * @author UIAM Team
 */
@Component
open class BridgeTunnelHub(
    private val router: BridgeTunnelRouter,
    private val identitySourceRepository: IdentitySourceRepository,
    private val eventPublisher: ApplicationEventPublisher,
    private val clock: Clock = Clock.systemUTC(),
    @Value("\${uiam.bridge.tunnel.max-frame-size-bytes:4194304}")
    private val maxFrameSizeBytes: Int = DEFAULT_MAX_FRAME_SIZE_BYTES,
) : BridgeTunnelRpc, BridgeTunnelEnvelopeSink {

    /**
     * 本节点 id：取自 [router]（节点 id 的唯一属主，[newBridgeTunnelNodeId] 于 router 装配期生成）。
     * 曾是独立构造参数（Task 16 回归根因 1）——上下文里唯一的 `String` bean 被撤掉后，
     * 标量类型不再有注入来源；hub 不持有自己的节点 id 副本，避免再造一个按类型注入的入口。
     */
    private val nodeId: String get() = router.nodeId

    private class SessionEntry(
        val sourceId: Long,
        val connection: BridgeTunnelConnection,
        openedAt: Instant,
    ) {
        @Volatile var lastInboundAt: Instant = openedAt
        @Volatile var lastPersistedAt: Instant = openedAt
    }

    private class PendingRequest(
        val future: CompletableFuture<Map<String, Any?>>,
        val method: String,
    )

    /** 跨节点 rpc_request 的回程记忆（会话持有节点把应答路由回发起节点收件箱） */
    private class ForwardedReply(
        val sourceUuid: String,
        val replyToNode: String,
        val expireAt: Instant,
    )

    private val sessions = ConcurrentHashMap<String, SessionEntry>()
    private val pending = ConcurrentHashMap<String, PendingRequest>()
    private val forwardedReplies = ConcurrentHashMap<String, ForwardedReply>()

    // ================================ WebSocket handler 回调 ================================

    /**
     * 会话建立：顶替同源旧会话，置 online，发布上线事件（唤醒 pending 同步任务）。
     *
     * 会话簿记（put 新条目、关闭被顶替连接、丢弃该源回程记录）无条件执行；
     * 可失败的步骤（presence/订阅、状态落库、事件发布）逐个兜底——
     * bookkeeping 失败绝不把刚建立的会话撕掉（no exception escapes）。
     */
    open fun onOpen(sourceUuid: String, sourceId: Long, connection: BridgeTunnelConnection) {
        val now = clock.instant()
        val previous = sessions.put(sourceUuid, SessionEntry(sourceId, connection, now))
        if (previous != null && previous.connection !== connection) {
            previous.connection.close(CLOSE_SUPERSEDED_STATUS)
        }
        dropForwardedReplies(sourceUuid)
        runCatching { router.onSessionOpened(sourceUuid) }
            .onFailure { logger.warn("bridge tunnel open presence failed: source={} reason={}", sourceUuid, it.javaClass.simpleName) }
        try {
            identitySourceRepository.updateTunnelStatus(sourceId, BridgeTunnelStatus.ONLINE, OffsetDateTime.now())
        } catch (ex: Exception) {
            logger.warn("bridge tunnel open status write failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
        }
        try {
            eventPublisher.publishEvent(BridgeTunnelOnlineEvent(sourceUuid))
        } catch (ex: Exception) {
            logger.warn("bridge tunnel open event failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
        }
        logger.info("bridge tunnel opened: source={} node={}", sourceUuid, nodeId)
    }

    /** 入站帧：刷新心跳/presence 后按类型分发（ping→pong，rpc_response→完成/转发）；不出异常 */
    open fun onText(sourceUuid: String, text: String) {
        val entry = sessions[sourceUuid] ?: return
        entry.lastInboundAt = clock.instant()
        try {
            router.touch(sourceUuid)
        } catch (ex: Exception) {
            logger.warn("bridge tunnel presence refresh failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
        }
        val frame = runCatching { MAPPER.readValue(text, BridgeTunnelFrame::class.java) }.getOrNull()
        if (frame == null) {
            logger.warn("bridge tunnel undecodable frame dropped: source={} node={}", sourceUuid, nodeId)
            return
        }
        when (frame.type) {
            BridgeTunnelFrame.TYPE_PING -> try {
                entry.connection.sendText(MAPPER.writeValueAsString(BridgeTunnelFrame.pong()))
            } catch (ex: Exception) {
                logger.warn("bridge tunnel pong send failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
            }
            BridgeTunnelFrame.TYPE_PONG -> Unit // 探测应答：入站帧已刷新心跳/presence
            BridgeTunnelFrame.TYPE_RPC_RESPONSE -> handleResponse(sourceUuid, frame)
            else -> logger.debug(
                "bridge tunnel unexpected frame ignored: source={} type={} node={}",
                sourceUuid, frame.type, nodeId,
            )
        }
    }

    /** 会话关闭：仅当前会话生效；无任何节点呈现该源时回写 offline（心跳 = 该会话最后入站时刻）；不出异常 */
    open fun onClose(sourceUuid: String, connection: BridgeTunnelConnection) {
        val entry = sessions[sourceUuid] ?: return
        if (entry.connection !== connection) return
        sessions.remove(sourceUuid, entry)
        dropForwardedReplies(sourceUuid)
        runCatching { router.onSessionClosed(sourceUuid) }
            .onFailure { logger.warn("bridge tunnel close presence failed: source={} reason={}", sourceUuid, it.javaClass.simpleName) }
        val presented = try {
            router.isPresent(sourceUuid)
        } catch (ex: Exception) {
            // presence 不可见时不回写 offline（避免翻转他节点正在呈现的源），交由对账器兜底
            logger.warn("bridge tunnel close presence check failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
            true
        }
        if (!presented) {
            try {
                identitySourceRepository.updateTunnelStatus(
                    entry.sourceId,
                    BridgeTunnelStatus.OFFLINE,
                    OffsetDateTime.ofInstant(entry.lastInboundAt, ZoneId.systemDefault()),
                )
            } catch (ex: Exception) {
                logger.warn("bridge tunnel close status write failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
            }
        }
        logger.info("bridge tunnel closed: source={} node={}", sourceUuid, nodeId)
    }

    /** ping 周期（[BridgeTunnelHeartbeat] 调度）：探测、关闭 idle 超时会话、按节流持久化心跳；会话间互相隔离 */
    open fun pingCycle() {
        val now = clock.instant()
        sessions.forEach { (sourceUuid, entry) ->
            try {
                val idle = Duration.between(entry.lastInboundAt, now)
                if (idle >= IDLE_TIMEOUT) {
                    logger.info("bridge tunnel idle session closed: source={} idleMs={} node={}", sourceUuid, idle.toMillis(), nodeId)
                    entry.connection.close(CLOSE_IDLE_STATUS)
                    return@forEach
                }
                entry.connection.sendText(MAPPER.writeValueAsString(BridgeTunnelFrame.ping()))
                if (Duration.between(entry.lastPersistedAt, now) >= HEARTBEAT_PERSIST_INTERVAL) {
                    entry.lastPersistedAt = now
                    identitySourceRepository.updateTunnelStatus(
                        entry.sourceId,
                        BridgeTunnelStatus.ONLINE,
                        OffsetDateTime.ofInstant(entry.lastInboundAt, ZoneId.systemDefault()),
                    )
                }
            } catch (ex: Exception) {
                logger.warn("bridge tunnel ping cycle step failed: source={} reason={}", sourceUuid, ex.javaClass.simpleName)
            }
        }
    }

    /** 清扫已过期的跨节点回程记录（[BridgeTunnelHeartbeat] 对账周期调用） */
    open fun sweepExpiredForwardedReplies() {
        val now = clock.instant()
        val removed = forwardedReplies.size
        forwardedReplies.entries.removeIf { it.value.expireAt.isBefore(now) }
        if (forwardedReplies.size != removed) {
            logger.debug("bridge tunnel forwarded replies swept: node={} remaining={}", nodeId, forwardedReplies.size)
        }
    }

    // ================================ BridgeTunnelEnvelopeSink ================================

    /** 命中本节点的信封分发：rpc_request 投本地连接并记忆回程；close 控制帧关旧会话；应答回程 */
    override fun accept(envelope: BridgeTunnelEnvelope) {
        val frame = envelope.frame
        when (frame.type) {
            BridgeTunnelFrame.TYPE_CLOSE -> {
                // 跨节点接管：presence 已属新节点，后续 close 流程不会回写 offline
                sessions[envelope.sourceUuid]?.connection?.close(CLOSE_SUPERSEDED_STATUS)
            }
            BridgeTunnelFrame.TYPE_RPC_REQUEST -> {
                val entry = sessions[envelope.sourceUuid] ?: return
                val frameId = frame.frameId
                val replyTo = envelope.replyToNode
                if (frameId != null && !replyTo.isNullOrBlank() && replyTo != nodeId) {
                    forwardedReplies[frameId] = ForwardedReply(
                        sourceUuid = envelope.sourceUuid,
                        replyToNode = replyTo,
                        expireAt = clock.instant().plus(FORWARDED_REPLY_RETENTION),
                    )
                }
                entry.connection.sendText(MAPPER.writeValueAsString(frame))
                logger.debug(
                    "bridge tunnel rpc forwarded: source={} method={} frame={} node={}",
                    envelope.sourceUuid, frame.method, frameId, nodeId,
                )
            }
            BridgeTunnelFrame.TYPE_RPC_RESPONSE -> handleResponse(envelope.sourceUuid, frame)
            else -> Unit
        }
    }

    // ================================ BridgeTunnelRpc ================================

    override fun isOnline(sourceUuid: String): Boolean =
        sessions.containsKey(sourceUuid) || router.isPresent(sourceUuid)

    /**
     * 发送 rpc_request 并等待匹配的 rpc_response。
     *
     * 调用方只见三种结果之一：payload、`ProblemException(identity_source_unreachable)`
     * （离线/超时/路由失败）、`BridgeTunnelRemoteException`（adapter `ok:false` 原样透传，
     * 绝不误报为不可达）。序列化失败同样折算成 unreachable。超出 [maxFrameSizeBytes] 的
     * 请求帧以 `ProblemException(validation_error)` 失败完成 future——不注册 pending、
     * 不写连接，本方法对尺寸问题从不抛出（Task 11：与容器入站缓冲同源的上限，防止把
     * adapter 应答撑破对端会话）。
     */
    override fun request(
        sourceUuid: String,
        method: String,
        payload: Map<String, Any?>,
        timeout: Duration,
    ): CompletableFuture<Map<String, Any?>> {
        val frameId = UUID.randomUUID().toString()
        val frame = BridgeTunnelFrame.request(frameId, method, payload)
        val frameText = try {
            MAPPER.writeValueAsString(frame)
        } catch (ex: Exception) {
            logger.warn("bridge tunnel rpc serialize failed: source={} method={} reason={}", sourceUuid, method, ex.javaClass.simpleName)
            return CompletableFuture.failedFuture(unreachableProblem("路由投递失败"))
        }
        if (frameText.toByteArray(Charsets.UTF_8).size > maxFrameSizeBytes) {
            return CompletableFuture.failedFuture(
                businessProblem(ErrorCodeEnum.VALIDATION_ERROR, "rpc_request 帧超过 max_frame_size 上限: $maxFrameSizeBytes 字节"),
            )
        }
        val entry = sessions[sourceUuid]
        val present = try {
            entry != null || router.isPresent(sourceUuid)
        } catch (ex: Exception) {
            logger.warn("bridge tunnel rpc presence check failed: source={} method={} reason={}", sourceUuid, method, ex.javaClass.simpleName)
            return CompletableFuture.failedFuture(unreachableProblem("presence 查询失败"))
        }
        if (!present) {
            return CompletableFuture.failedFuture(unreachableProblem("源不在线: $sourceUuid"))
        }
        val raw = CompletableFuture<Map<String, Any?>>()
        pending[frameId] = PendingRequest(raw, method)
        raw.whenComplete { _, _ -> pending.remove(frameId) }
        val guarded = raw
            .orTimeout(timeout.toMillis(), TimeUnit.MILLISECONDS)
            .handle { result, ex ->
                val failure = if (ex is CompletionException) ex.cause ?: ex else ex
                when (failure) {
                    null -> result
                    is ProblemException -> throw failure
                    is BridgeTunnelRemoteException -> throw failure
                    else -> throw unreachableProblem("等待 rpc_response 失败或超时（${timeout.toMillis()}ms）")
                }
            }
        // 本节点持有会话直投；否则经源 topic 路由到会话持有节点（信封带 replyTo = 本节点）
        try {
            val current = sessions[sourceUuid]
            if (current != null) {
                current.connection.sendText(frameText)
            } else {
                router.routeToSource(sourceUuid, BridgeTunnelEnvelope(sourceUuid, nodeId, frame))
            }
        } catch (ex: Exception) {
            logger.warn("bridge tunnel rpc delivery failed: source={} method={} frame={} reason={}", sourceUuid, method, frameId, ex.javaClass.simpleName)
            raw.completeExceptionally(unreachableProblem("路由投递失败"))
            return guarded
        }
        logger.debug("bridge tunnel rpc dispatched: source={} method={} frame={} node={}", sourceUuid, method, frameId, nodeId)
        return guarded
    }

    /** 发送通知帧（无挂起 future）；源离线或路由失败一律记日志的 no-op */
    override fun notify(sourceUuid: String, method: String, payload: Map<String, Any?>) {
        val frame = BridgeTunnelFrame.request(UUID.randomUUID().toString(), method, payload)
        val local = sessions[sourceUuid]
        try {
            when {
                local != null -> local.connection.sendText(MAPPER.writeValueAsString(frame))
                router.isPresent(sourceUuid) -> router.routeToSource(sourceUuid, BridgeTunnelEnvelope(sourceUuid, nodeId, frame))
                else -> {
                    // 离线静默丢弃：trigger_pull 等通知由隧道上线事件按存活 pending 补发
                    logger.info("bridge tunnel notify dropped offline: source={} method={} node={}", sourceUuid, method, nodeId)
                    return
                }
            }
        } catch (ex: Exception) {
            logger.warn("bridge tunnel notify delivery failed: source={} method={} reason={}", sourceUuid, method, ex.javaClass.simpleName)
            return
        }
        logger.debug("bridge tunnel notify dispatched: source={} method={} frame={} node={}", sourceUuid, method, frame.frameId, nodeId)
    }

    // ================================ private ================================

    /** rpc_response 完成挂起 future（adapter 错误原样透传），或按回程记忆转发给发起节点 */
    private fun handleResponse(sourceUuid: String, frame: BridgeTunnelFrame) {
        val frameId = frame.frameId
        if (frameId.isNullOrBlank()) return
        val local = pending.remove(frameId)
        if (local != null) {
            if (frame.ok == true) {
                local.future.complete(frame.payload ?: emptyMap())
                logger.debug("bridge tunnel rpc ok: source={} method={} frame={} node={}", sourceUuid, local.method, frameId, nodeId)
            } else {
                val error = frame.error
                local.future.completeExceptionally(
                    BridgeTunnelRemoteException(
                        error?.code ?: REMOTE_ERROR_CODE,
                        error?.message ?: "adapter 返回失败",
                    ),
                )
                logger.debug(
                    "bridge tunnel rpc failed: source={} method={} frame={} code={} node={}",
                    sourceUuid, local.method, frameId, error?.code, nodeId,
                )
            }
            return
        }
        val reply = forwardedReplies.remove(frameId)
        if (reply != null) {
            if (clock.instant().isAfter(reply.expireAt)) {
                // 发起方 future 早已按超时失败：过期记录只丢弃，不再路由
                logger.debug("bridge tunnel forwarded reply expired, dropped: source={} frame={}", sourceUuid, frameId)
                return
            }
            try {
                router.routeToNode(reply.replyToNode, BridgeTunnelEnvelope(sourceUuid, reply.replyToNode, frame))
            } catch (ex: Exception) {
                logger.warn("bridge tunnel reply routing failed: source={} frame={} reason={}", sourceUuid, frameId, ex.javaClass.simpleName)
            }
            return
        }
        logger.debug("bridge tunnel rpc response unknown frame id ignored: source={} frame={} node={}", sourceUuid, frameId, nodeId)
    }

    /** 丢弃某源的全部跨节点回程记录（会话被顶替或关闭时，发起方 future 语义已由新会话/超时接管） */
    private fun dropForwardedReplies(sourceUuid: String) {
        forwardedReplies.values.removeIf { it.sourceUuid == sourceUuid }
    }

    /** identity_source_unreachable 业务失败（离线与超时共用同一出口，问题码 = errorCode.problemCode） */
    private fun unreachableProblem(detail: String): ProblemException =
        businessProblem(ErrorCodeEnum.IDENTITY_SOURCE_UNREACHABLE, detail)

    companion object {
        private val logger = LoggerFactory.getLogger(BridgeTunnelHub::class.java)

        /** JSON（Jackson 3；Kotlin module 经 ServiceLoader 发现） */
        val MAPPER: JsonMapper = JsonMapper.builder().findAndAddModules().build()

        /** ping 探测周期 */
        val PING_INTERVAL: Duration = Duration.ofSeconds(25)

        /** idle 超时（75 秒无入站帧 → 关闭；与路由器 presence TTL 一致） */
        val IDLE_TIMEOUT: Duration = Duration.ofSeconds(75)

        /** last_heartbeat_at 落库节流（每次状态转换必写，转换之间最多 15 秒一次） */
        val HEARTBEAT_PERSIST_INTERVAL: Duration = Duration.ofSeconds(15)

        /** 跨节点回程记录保留期（≥ 最长方法超时 30 秒；过期即无意义——发起方 future 已失败） */
        val FORWARDED_REPLY_RETENTION: Duration = Duration.ofMinutes(2)

        /** 出站 rpc_request 帧上限（字节）：`uiam.bridge.tunnel.max-frame-size-bytes` 默认值（4 MiB） */
        const val DEFAULT_MAX_FRAME_SIZE_BYTES = 4194304

        private val CLOSE_IDLE_STATUS = CloseStatus(1001, "idle timeout")
        private val CLOSE_SUPERSEDED_STATUS = CloseStatus(1000, "superseded by a new tunnel session")
        private const val REMOTE_ERROR_CODE = "remote_error"
    }
}
