package net.uiam.authn.domain.convert

import net.uiam.authn.domain.entity.DevicePolicyEntity
import net.uiam.authn.domain.entity.UserDeviceEntity
import net.uiam.authn.domain.resp.DevicePolicyResp
import net.uiam.authn.domain.resp.UserDeviceResp

/**
 * 设备相关转换函数
 *
 * @author UIAM Team
 * @since 2026-02-06
 */

/**
 * 将用户设备实体转换为响应对象
 */
fun UserDeviceEntity.toUserDeviceResp(): UserDeviceResp {
    return UserDeviceResp(
        id = uuid ?: id?.toString() ?: "",
        internalId = id,
        deviceType = deviceType ?: "",
        deviceTypeName = getDeviceTypeName(deviceType),
        deviceName = deviceName,
        isCurrent = isCurrent,
        lastActiveAt = lastActiveAt,
        ipAddress = ipAddress,
        location = location,
        createdAt = createdAt,
        updatedAt = updatedAt,
        isRevoked = isRevoked,
        revokedReason = revokedReason,
        revokedAt = revokedAt,
        deviceFingerprint = deviceFingerprint,
        isTrusted = isTrusted
    )
}

/**
 * 将设备策略实体转换为响应对象
 */
fun DevicePolicyEntity.toDevicePolicyResp(): DevicePolicyResp {
    return DevicePolicyResp(
        id = uuid ?: id?.toString() ?: "",
        deviceType = deviceType ?: "",
        deviceTypeName = getDeviceTypeName(deviceType),
        maxConcurrent = maxConcurrent,
        maxTotal = maxTotal,
        kickStrategy = kickStrategy ?: "",
        kickStrategyName = getKickStrategyName(kickStrategy),
        idleTimeoutMinutes = idleTimeoutMinutes,
        isEnabled = isEnabled,
        createdAt = createdAt,
        updatedAt = updatedAt
    )
}

/**
 * 获取设备类型名称
 */
fun getDeviceTypeName(deviceType: String?): String {
    return when (deviceType) {
        UserDeviceEntity.DEVICE_TYPE_IOS -> "iOS"
        UserDeviceEntity.DEVICE_TYPE_ANDROID -> "Android"
        UserDeviceEntity.DEVICE_TYPE_WEB -> "Web浏览器"
        UserDeviceEntity.DEVICE_TYPE_DESKTOP -> "桌面应用"
        else -> "未知设备"
    }
}

/**
 * 获取踢出策略名称
 */
fun getKickStrategyName(strategy: String?): String {
    return when (strategy) {
        UserDeviceEntity.KICK_STRATEGY_OLDEST -> "踢出最旧设备"
        UserDeviceEntity.KICK_STRATEGY_NEWEST -> "拒绝新登录"
        UserDeviceEntity.KICK_STRATEGY_ALL -> "踢出全部同类型设备"
        else -> "未知策略"
    }
}
