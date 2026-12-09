package net.uiam.core.domain.constant

import tech.zhenbei.unilibs.common.exception.ErrorCode
import org.springframework.http.HttpStatus

/**
 * UIAM 错误码常量
 * 错误码范围：1-050-000-000 ~ 1-050-999-999
 *
 * @author UIAM Team
 */
object ErrorCodeConstants {

    // ========== 租户相关 1-050-001-000 ==========
    val TENANT_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "租户不存在")
    val TENANT_CODE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "租户代码已存在")
    val TENANT_EXPIRED = ErrorCode(HttpStatus.FORBIDDEN, "租户已过期")
    val TENANT_DISABLED = ErrorCode(HttpStatus.FORBIDDEN, "租户已禁用")

    // ========== 空间相关 1-050-002-000 ==========
    val SPACE_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "空间不存在")
    val SPACE_CODE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "空间代码已存在")
    val SPACE_DISABLED = ErrorCode(HttpStatus.FORBIDDEN, "空间已禁用")

    // ========== 用户相关 1-050-003-000 ==========
    val USER_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "用户不存在")
    val USER_USERNAME_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "用户名已存在")
    val USER_MOBILE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "手机号已存在")
    val USER_EMAIL_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "邮箱已存在")
    val USER_DISABLED = ErrorCode(HttpStatus.FORBIDDEN, "用户已禁用")
    val USER_LOCKED = ErrorCode(HttpStatus.FORBIDDEN, "用户已锁定")
    val USER_PASSWORD_ERROR = ErrorCode(HttpStatus.UNAUTHORIZED, "密码错误")

    // ========== 组织相关 1-050-004-000 ==========
    val ORGANIZATION_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "组织不存在")
    val ORGANIZATION_CODE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "组织代码已存在")
    val ORGANIZATION_HAS_CHILDREN = ErrorCode(HttpStatus.BAD_REQUEST, "存在子组织，无法删除")

    // ========== 角色相关 1-050-005-000 ==========
    val ROLE_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "角色不存在")
    val ROLE_CODE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "角色代码已存在")
    val ROLE_BUILTIN = ErrorCode(HttpStatus.FORBIDDEN, "内置角色，无法修改")

    // ========== 权限相关 1-050_006-000 ==========
    val PERMISSION_NOT_EXISTS = ErrorCode(HttpStatus.NOT_FOUND, "权限不存在")
    val PERMISSION_CODE_DUPLICATE = ErrorCode(HttpStatus.BAD_REQUEST, "权限代码已存在")
    val PERMISSION_DENIED = ErrorCode(HttpStatus.FORBIDDEN, "没有权限")
}
