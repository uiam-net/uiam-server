package net.uiam.core.util

import org.springframework.web.context.request.RequestContextHolder
import org.springframework.web.context.request.ServletRequestAttributes
import net.uiam.core.domain.enums.ErrorCodeEnum
import net.uiam.core.exception.throwError

/**
 * Passkey RP-ID 域名铁律（human-oidc-login spec §7，WebAuthn 协议约束）。
 *
 * `space.passkeyRpId` 必须是访问域名（托管登录页 origin 的 host）的可注册域后缀：
 * `host == rpId || host.endsWith("." + rpId)`。两处硬校验共用本文件函数：
 * - assertion options：对请求 host 校验（WebAuthnServiceImpl.startLogin）；
 * - space.passkeyRpId 保存/更新：对当前请求 host 校验（SpaceRepository）。
 *
 * 部署约定：uiam 与业务应用同父域部署（如 `auth.{base-domain}` + `app.{base-domain}`）
 * 时 rpId 设为 `{base-domain}`；跨父域时 passkey ceremony 只能发生在 uiam 域。
 */

/** RP-ID 与访问域名是否满足可注册域后缀关系 */
fun passkeyRpIdMatchesHost(rpId: String, host: String): Boolean {
    return host == rpId || host.endsWith(".$rpId")
}

/**
 * 硬校验 RP-ID 与访问域名的后缀关系，不满足即 VALIDATION_ERROR。
 * 任一侧为空跳过（空值只应出现在非 HTTP 上下文，由调用方决定是否放行）。
 */
fun validateRpIdMatchesHost(rpId: String?, host: String?) {
    if (rpId.isNullOrBlank() || host.isNullOrBlank()) {
        return
    }
    throwError(
        !passkeyRpIdMatchesHost(rpId, host),
        ErrorCodeEnum.VALIDATION_ERROR,
        "passkey rpId 与访问域名不匹配 (rpId=%s, host=%s)", rpId, host
    )
}

/**
 * space.passkeyRpId 保存/更新路径的校验入口：rpId 非空且当前线程存在 HTTP 请求时
 * 才执行硬校验。无请求上下文（种子数据、SystemInitService 等内部初始化）时跳过，
 * 运行期由 assertion options 的 host 校验兜底。
 */
fun validatePasskeyRpIdOnSave(rpId: String?) {
    if (rpId.isNullOrBlank()) {
        return
    }
    val host = currentRequestHost() ?: return
    validateRpIdMatchesHost(rpId, host)
}

/** 当前 HTTP 请求的 host（不含端口）；无请求上下文返回 null */
fun currentRequestHost(): String? {
    return try {
        (RequestContextHolder.getRequestAttributes() as? ServletRequestAttributes)?.request?.serverName
    } catch (e: Exception) {
        null
    }
}
