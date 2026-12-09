package net.uiam.authn.event

/**
 * 应用 JWKS 缓存失效事件。
 *
 * 密钥轮换（新 ACTIVE key 落库 / 旧 key 转 PASSIVE）后由 authn-biz 发布；
 * 各 JWKS 缓存持有方监听并清空对应应用（appId 为空表示全量）的进程内缓存，
 * 保证"轮换后新 kid 立即可见、旧 kid 在宽限期内保留"。事件定义在 authn-api，
 * 使 protocol-oidc（仅依赖 authn-api）的 JWK Source 缓存也能收到通知。
 *
 * @param appId 应用内部 id；null = 全量失效
 * @param kid 本次轮换产生的新 kid（仅日志/观测用）
 */
data class ApplicationJwksCacheEvictEvent(
    val appId: Long?,
    val kid: String? = null
)
