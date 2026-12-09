package net.uiam.authn.util

/**
 * 设备工具类
 *
 * 用于解析 User-Agent 字符串，提取设备信息
 *
 * @author UIAM Team
 */
object DeviceUtils {

    /**
     * 解析设备信息
     *
     * @param userAgent User-Agent 字符串
     * @return 设备信息（类型和名称）
     */
    fun parseDevice(userAgent: String?): DeviceInfo {
        if (userAgent.isNullOrBlank()) {
            return DeviceInfo("desktop", "Unknown Device")
        }

        val ua = userAgent.lowercase()

        // 检测移动设备
        if (ua.contains("android")) {
            val androidVersion = extractAndroidVersion(ua)
            val deviceName = extractAndroidDeviceName(ua)
            return DeviceInfo("mobile", "Android $androidVersion - $deviceName")
        }

        if (ua.contains("iphone") || ua.contains("ipad")) {
            val iosVersion = extractIOSVersion(ua)
            val deviceType = if (ua.contains("ipad")) "iPad" else "iPhone"
            return DeviceInfo("mobile", "iOS $iosVersion - $deviceType")
        }

        if (ua.contains("windows phone")) {
            return DeviceInfo("mobile", "Windows Phone")
        }

        // 检测平板设备
        if (ua.contains("ipad")) {
            return DeviceInfo("tablet", "iPad")
        }

        if (ua.contains("tablet") || ua.contains("kindle") || ua.contains("samsung tab")) {
            return DeviceInfo("tablet", "Tablet Device")
        }

        // 检测桌面操作系统
        if (ua.contains("windows")) {
            val windowsVersion = extractWindowsVersion(ua)
            val browser = extractBrowserName(ua)
            return DeviceInfo("desktop", "Windows $windowsVersion - $browser")
        }

        if (ua.contains("mac os x") || ua.contains("macintosh")) {
            val macVersion = extractMacVersion(ua)
            val browser = extractBrowserName(ua)
            return DeviceInfo("desktop", "macOS $macVersion - $browser")
        }

        if (ua.contains("linux")) {
            val distro = extractLinuxDistro(ua)
            val browser = extractBrowserName(ua)
            return DeviceInfo("desktop", "Linux $distro - $browser")
        }

        // 默认情况
        val browser = extractBrowserName(ua)
        return DeviceInfo("desktop", browser ?: "Unknown Device")
    }

    /**
     * 解析浏览器信息（公开方法）
     *
     * @param userAgent User-Agent 字符串
     * @return 浏览器名称
     */
    fun parseBrowser(userAgent: String?): String? {
        if (userAgent.isNullOrBlank()) {
            return null
        }
        return extractBrowserName(userAgent.lowercase())
    }

    /**
     * 提取 Android 版本
     */
    private fun extractAndroidVersion(ua: String): String {
        val regex = Regex("""android\s*([\d.]+)""")
        return regex.find(ua)?.groupValues?.get(1) ?: ""
    }

    /**
     * 提取 Android 设备名称
     */
    private fun extractAndroidDeviceName(ua: String): String {
        // 常见Android设备制造商
        val manufacturers = listOf(
            "samsung", "huawei", "xiaomi", "oppo", "vivo", "oneplus",
            "pixel", "htc", "sony", "lg", "motorola", "nokia", "lenovo"
        )

        for (manufacturer in manufacturers) {
            if (ua.contains(manufacturer, ignoreCase = true)) {
                return manufacturer.replaceFirstChar { it.uppercase() }
            }
        }

        return "Android Device"
    }

    /**
     * 提取 iOS 版本
     */
    private fun extractIOSVersion(ua: String): String {
        val regex = Regex("""os\s*([\d_]+)""")
        return regex.find(ua)?.groupValues?.get(1)?.replace("_", ".") ?: ""
    }

    /**
     * 提取 Windows 版本
     */
    private fun extractWindowsVersion(ua: String): String {
        return when {
            ua.contains("windows nt 10.0") || ua.contains("windows 10") -> "10"
            ua.contains("windows nt 6.3") -> "8.1"
            ua.contains("windows nt 6.2") -> "8"
            ua.contains("windows nt 6.1") -> "7"
            ua.contains("windows nt 6.0") -> "Vista"
            ua.contains("windows nt 5.1") -> "XP"
            else -> ""
        }
    }

    /**
     * 提取 macOS 版本
     */
    private fun extractMacVersion(ua: String): String {
        val regex = Regex("""mac os x\s*([\d_.]+)""")
        return regex.find(ua)?.groupValues?.get(1)?.replace("_", ".") ?: ""
    }

    /**
     * 提取 Linux 发行版
     */
    private fun extractLinuxDistro(ua: String): String {
        return when {
            ua.contains("ubuntu") -> "Ubuntu"
            ua.contains("fedora") -> "Fedora"
            ua.contains("debian") -> "Debian"
            ua.contains("arch") -> "Arch"
            ua.contains("centos") -> "CentOS"
            else -> ""
        }
    }

    /**
     * 提取浏览器名称
     */
    private fun extractBrowserName(ua: String): String? {
        return when {
            ua.contains("edg/") -> "Edge"
            ua.contains("chrome/") && !ua.contains("edg/") -> "Chrome"
            ua.contains("safari/") && !ua.contains("chrome/") -> "Safari"
            ua.contains("firefox/") -> "Firefox"
            ua.contains("opera/") -> "Opera"
            ua.contains("trident/") || ua.contains("msie") -> "Internet Explorer"
            else -> null
        }
    }

    /**
     * 设备信息
     */
    data class DeviceInfo(
        val deviceType: String,  // mobile, tablet, desktop
        val deviceName: String   // 用户友好的设备名称
    )
}
