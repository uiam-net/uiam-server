package net.uiam.core.exception

import net.uiam.core.domain.enums.ErrorCodeEnum

/**
 * UIAM 业务异常基类
 *
 * @author UIAM Team
 */
open class UiamException(
    val errorCode: ErrorCodeEnum,
    override val message: String = errorCode.message,
    override val cause: Throwable? = null
) : RuntimeException(message, cause)

/**
 * 认证异常
 */
class AuthenticationException(
    errorCode: ErrorCodeEnum = ErrorCodeEnum.AUTHENTICATION_FAILED,
    message: String = errorCode.message,
    cause: Throwable? = null
) : UiamException(errorCode, message, cause)

/**
 * 授权异常
 */
class AuthorizationException(
    errorCode: ErrorCodeEnum = ErrorCodeEnum.ACCESS_DENIED,
    message: String = errorCode.message,
    cause: Throwable? = null
) : UiamException(errorCode, message, cause)

/**
 * 资源未找到异常
 */
class ResourceNotFoundException(
    val resourceType: String,
    val resourceId: Any?,
    errorCode: ErrorCodeEnum = ErrorCodeEnum.RESOURCE_NOT_FOUND,
    message: String = "Resource not found: $resourceType with id $resourceId"
) : UiamException(errorCode, message)

/**
 * 业务规则异常
 */
class BusinessException(
    errorCode: ErrorCodeEnum = ErrorCodeEnum.BUSINESS_ERROR,
    message: String = errorCode.message,
    cause: Throwable? = null
) : UiamException(errorCode, message, cause)

/**
 * 参数验证异常
 */
class ValidationException(
    val field: String? = null,
    errorCode: ErrorCodeEnum = ErrorCodeEnum.VALIDATION_ERROR,
    message: String = errorCode.message
) : UiamException(errorCode, message)

/**
 * Token 异常
 */
class TokenException(
    errorCode: ErrorCodeEnum = ErrorCodeEnum.TOKEN_INVALID,
    message: String = errorCode.message,
    cause: Throwable? = null
) : UiamException(errorCode, message, cause)

/**
 * 租户异常
 */
class TenantException(
    errorCode: ErrorCodeEnum = ErrorCodeEnum.TENANT_NOT_FOUND,
    message: String = errorCode.message
) : UiamException(errorCode, message)
