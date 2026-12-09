package net.uiam.core.domain.constant

/**
 * UIAM 常量定义
 *
 * @author UIAM Team
 */
object UiamConstants {

    // ========== 系统常量 ==========
    const val DEFAULT_TENANT_CODE = "default"
    const val SYSTEM_USER_ID = 0L
    const val SYSTEM_USERNAME = "system"

    // ========== 用户状态 ==========
    object UserStatus {
        const val ACTIVE = "ACTIVE"
        const val DISABLED = "DISABLED"
        const val LOCKED = "LOCKED"
        const val EXPIRED = "EXPIRED"
        const val PENDING = "PENDING"
    }

    // ========== 用户类型 ==========
    object UserType {
        const val ADMIN = "ADMIN"
        const val NORMAL = "NORMAL"
        const val SERVICE = "SERVICE"
    }

    // ========== 角色类型 ==========
    object RoleType {
        const val SYSTEM = "SYSTEM"
        const val CUSTOM = "CUSTOM"
    }

    // ========== 权限类型 ==========
    object PermissionType {
        const val MENU = "MENU"
        const val BUTTON = "BUTTON"
        const val API = "API"
        const val DATA = "DATA"
    }

    // ========== OAuth2 常量 ==========
    object OAuth2 {
        const val GRANT_TYPE_PASSWORD = "password"
        const val GRANT_TYPE_AUTHORIZATION_CODE = "authorization_code"
        const val GRANT_TYPE_CLIENT_CREDENTIALS = "client_credentials"
        const val GRANT_TYPE_REFRESH_TOKEN = "refresh_token"
        const val GRANT_TYPE_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code"

        const val SCOPE_OPENID = "openid"
        const val SCOPE_PROFILE = "profile"
        const val SCOPE_EMAIL = "email"
        const val SCOPE_PHONE = "phone"
        const val SCOPE_ADDRESS = "address"

        const val TOKEN_TYPE_BEARER = "Bearer"
    }

    // ========== JWT Claims ==========
    object JwtClaims {
        const val USER_ID = "user_id"
        const val USERNAME = "username"
        const val TENANT_CODE = "tenant_code"
        const val USER_TYPE = "user_type"
        const val JTI = "jti"
        const val ROLES = "roles"
        const val PERMISSIONS = "permissions"
    }

    // ========== HTTP Headers ==========
    object Headers {
        const val AUTHORIZATION = "Authorization"
        const val BEARER_PREFIX = "Bearer "
        const val TENANT_CODE = "X-Tenant-Code"
        const val TRACE_ID = "X-Trace-Id"
        const val REQUEST_ID = "X-Request-Id"
        const val USER_AGENT = "User-Agent"
        const val X_FORWARDED_FOR = "X-Forwarded-For"
        const val X_REAL_IP = "X-Real-IP"
    }

    // ========== Redis Key 前缀 ==========
    object RedisKeys {
        const val PREFIX = "uiam:"
        const val USER_CACHE = "${PREFIX}user:"
        const val TOKEN_BLACKLIST = "${PREFIX}token:blacklist:"
        const val ACTIVE_TOKENS = "${PREFIX}user:active_tokens:"
        const val AUTHORIZATION = "${PREFIX}oauth2:authorization:"
        const val LOGIN_ATTEMPTS = "${PREFIX}login:attempts:"
        const val CAPTCHA = "${PREFIX}captcha:"
        const val MFA_CODE = "${PREFIX}mfa:"
        const val SESSION = "${PREFIX}session:"
    }

    // ========== 缓存过期时间（秒） ==========
    object CacheTtl {
        const val USER_CACHE = 3600L           // 1 小时
        const val PERMISSION_CACHE = 1800L     // 30 分钟
        const val TOKEN_BLACKLIST = 604800L    // 7 天
        const val CAPTCHA = 300L               // 5 分钟
        const val MFA_CODE = 300L              // 5 分钟
        const val LOGIN_ATTEMPTS = 1800L       // 30 分钟
    }

    // ========== 成员类型 ==========
    object MemberType {
        const val STANDARD = "STANDARD"
        const val ADMIN = "ADMIN"
        const val EXTERNAL = "EXTERNAL"
    }

    // ========== 成员状态 ==========
    object MemberStatus {
        const val ACTIVE = 1
        const val DISABLED = 0
        const val INVITED = 2
        const val DECLINED = 3
    }

    // ========== 凭证作用域 ==========
    object CredentialScope {
        const val GLOBAL = "GLOBAL"
        const val TENANT = "TENANT"
        const val EXTERNAL = "EXTERNAL"
    }

    // ========== 凭证类型 ==========
    object CredentialType {
        const val PASSWORD = "PASSWORD"
        const val TOTP = "TOTP"
        const val SMS = "SMS"
        const val EMAIL = "EMAIL"
        const val WEBAUTHN = "WEBAUTHN"
        const val SOCIAL = "SOCIAL"
        const val LDAP = "LDAP"
        const val SAML = "SAML"
    }

    // ========== 凭证状态 ==========
    object CredentialStatus {
        const val ACTIVE = 1
        const val DISABLED = 0
        const val EXPIRED = 2
        const val REVOKED = 3
    }

    // ========== 分页默认值 ==========
    object Pagination {
        const val DEFAULT_PAGE = 1
        const val DEFAULT_SIZE = 20
        const val MAX_SIZE = 1000
    }
}
