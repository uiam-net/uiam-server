package net.uiam.authn.util

import java.security.MessageDigest
import java.util.*

/**
 * 设备指纹生成工具类
 *
 * 用于生成唯一的设备标识符，基于：
 * - User-Agent
 * - 屏幕分辨率
 * - 时区
 * - 语言
 * - 平台信息
 *
 * @author UIAM Team
@since 2026-02-07
 */
object DeviceFingerprintUtil {

    /**
     * 生成设备指纹
     *
     * @param userAgent User-Agent 字符串
     * @param screenWidth 屏幕宽度（可选）
     * @param screenHeight 屏幕高度（可选）
     * @param timezone 时区（可选）
     * @param language 语言（可选）
     * @param platform 平台（可选）
     * @return 设备指纹（SHA-256 Hash，十六进制字符串）
     */
    fun generateFingerprint(
        userAgent: String?,
        screenWidth: Int? = null,
        screenHeight: Int? = null,
        timezone: String? = null,
        language: String? = null,
        platform: String? = null
    ): String {
        val fingerprintData = buildString {
            append(userAgent ?: "")
            append("|")
            append(screenWidth ?: "")
            append("x")
            append(screenHeight ?: "")
            append("|")
            append(timezone ?: "")
            append("|")
            append(language ?: "")
            append("|")
            append(platform ?: "")
        }

        // 使用 SHA-256 生成哈希
        val digest = MessageDigest.getInstance("SHA-256")
        val hashBytes = digest.digest(fingerprintData.toByteArray(Charsets.UTF_8))

        // 转换为十六进制字符串
        return hashBytes.joinToString("") { "%02x".format(it) }
    }

    /**
     * 生成简化版设备指纹（仅基于 User-Agent）
     *
     * @param userAgent User-Agent 字符串
     * @return 设备指纹
     */
    fun generateSimpleFingerprint(userAgent: String?): String {
        return generateFingerprint(userAgent)
    }

    /**
     * 生成设备 ID（基于随机 UUID）
     *
     * @return 设备 ID
     */
    fun generateDeviceId(): String {
        return UUID.randomUUID().toString().replace("-", "")
    }

    /**
     * 比较两个指纹是否相似（容忍度：75% 相似度）
     *
     * @param fingerprint1 指纹1
     * @param fingerprint2 指纹2
     * @return 是否相似
     */
    fun isSimilarFingerprint(fingerprint1: String, fingerprint2: String): Boolean {
        if (fingerprint1 == fingerprint2) return true
        if (fingerprint1.length != fingerprint2.length) return false

        // 计算汉明距离
        var diffCount = 0
        for (i in fingerprint1.indices) {
            if (fingerprint1[i] != fingerprint2[i]) {
                diffCount++
            }
        }

        // 允许 25% 的差异
        val maxDiff = fingerprint1.length / 4
        return diffCount <= maxDiff
    }

    /**
     * 从 User-Agent 提取设备信息
     *
     * @param userAgent User-Agent 字符串
     * @return 设备信息描述
     */
    fun extractDeviceInfo(userAgent: String?): String {
        if (userAgent.isNullOrBlank()) return "Unknown Device"

        return when {
            userAgent.contains("iPhone") && userAgent.contains("Safari") -> "iPhone Safari"
            userAgent.contains("iPhone") -> "iPhone"
            userAgent.contains("iPad") && userAgent.contains("Safari") -> "iPad Safari"
            userAgent.contains("iPad") -> "iPad"
            userAgent.contains("Android") && userAgent.contains("Mobile") -> "Android Mobile"
            userAgent.contains("Android") -> "Android Tablet"
            userAgent.contains("Chrome") && userAgent.contains("Edg") -> "Edge"
            userAgent.contains("Chrome") -> "Chrome"
            userAgent.contains("Firefox") -> "Firefox"
            userAgent.contains("Safari") && !userAgent.contains("Chrome") -> "Safari"
            userAgent.contains("Macintosh") -> "macOS"
            userAgent.contains("Windows") -> "Windows"
            userAgent.contains("Linux") -> "Linux"
            else -> "Web Browser"
        }
    }
}
