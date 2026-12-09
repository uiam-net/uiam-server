package net.uiam.authn.util

import java.nio.charset.StandardCharsets
import java.util.*

/**
 * WebAuthn 编解码工具类
 *
 * 用于处理 Base64URL 编码的 WebAuthn 数据
 *
 * @author UIAM Team
 * @since 2026-02-06
 */
object WebAuthnCodecs {

    private val base64UrlEncoder = Base64.getUrlEncoder().withoutPadding()
    private val base64UrlDecoder = Base64.getUrlDecoder()


    /**
     * 将字节数组编码为 Base64URL 字符串
     */
    fun base64UrlEncode(bytes: ByteArray): String {
        return base64UrlEncoder.encodeToString(bytes)
    }

    /**
     * 将 Base64URL 字符串解码为字节数组
     */
    fun base64UrlDecode(str: String): ByteArray {
        return base64UrlDecoder.decode(str)
    }

    /**
     * 将字符串编码为 Base64URL 字符串
     */
    fun base64UrlEncodeToString(str: String): String {
        return base64UrlEncode(str.toByteArray(StandardCharsets.UTF_8))
    }

    /**
     * 将 Base64URL 字符串解码为字符串
     */
    fun base64UrlDecodeToString(str: String): String {
        return String(base64UrlDecode(str), StandardCharsets.UTF_8)
    }

    /**
     * 将字节数组转换为十六进制字符串
     */
    fun bytesToHex(bytes: ByteArray): String {
        return bytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * 将十六进制字符串转换为字节数组
     */
    fun hexToBytes(hex: String): ByteArray {
        return hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
    }
}
