package net.uiam.core.exception

import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.ProblemException

/**
 * 异常抛出工具函数（R6/R7 换接，2026-10-31）
 *
 * 桥接 ErrorCodeEnum 与 unilibs-rest 的 [ProblemException]：
 * - wire 恒 problem+json（RFC 9457），业务分类落 string `code`（= errorCode.problemCode，
 *   装配期注册进 ProblemRegistry），HTTP status 由码表映射，动态文案落 `detail`；
 * - 旧 `UniBusinessException`（int 码族）自本批退役，不再出现在响应路径
 *   （unilibs 库 advice 对遗留族仅留状态桶适配层，存量域代码应全部走本函数）；
 * - 调用面（签名/语义）不变：全仓 1190 处 throwError 调用点零改动。
 *
 * @author UIAM Team
 * @since 2026-02-18
 */

/**
 * 抛出 ErrorCodeEnum 对应的业务异常（detail = 枚举默认文案，message 语义与旧实现一致）
 */
@Throws(ProblemException::class)
fun throwError(errorCode: ErrorCodeEnum): Nothing {
    throw ProblemException(errorCode.problemCode, detail = errorCode.message)
}

/**
 * 条件抛出 ErrorCodeEnum 对应的业务异常
 */
@Throws(ProblemException::class)
fun throwError(should: Boolean, errorCode: ErrorCodeEnum): Unit {
    if (should) {
        throwError(errorCode)
    }
}

/**
 * 抛出带自定义消息的 ErrorCodeEnum 业务异常
 */
@Throws(ProblemException::class)
fun throwError(errorCode: ErrorCodeEnum, message: String): Nothing {
    throw ProblemException(errorCode.problemCode, detail = message)
}

/**
 * 条件抛出带自定义消息的 ErrorCodeEnum 业务异常
 */
@Throws(ProblemException::class)
fun throwError(should: Boolean, errorCode: ErrorCodeEnum, message: String): Unit {
    if (should) {
        throwError(errorCode, message)
    }
}

/**
 * 构造（但不抛出）与 [throwError] 同构的业务失败对象。
 *
 * Servlet 过滤器先于 DispatcherServlet，抛出的异常到不了 controller advice；过滤器层
 * 用它把业务失败交给 MVC 异常解析器（`MvcExceptionDelegate`），与 controller 走同一出口。
 */
fun businessProblem(errorCode: ErrorCodeEnum, message: String = errorCode.message): ProblemException =
    ProblemException(errorCode.problemCode, detail = message)

/**
 * 抛出带格式化消息的 ErrorCodeEnum 业务异常
 */
@Throws(ProblemException::class)
fun throwError(errorCode: ErrorCodeEnum, message: String, vararg args: Any?): Nothing {
    throw ProblemException(errorCode.problemCode, detail = String.format(message, *args))
}

/**
 * 条件抛出带格式化消息的 ErrorCodeEnum 业务异常
 */
@Throws(ProblemException::class)
fun throwError(should: Boolean, errorCode: ErrorCodeEnum, message: String, vararg args: Any?): Unit {
    if (should) {
        throwError(errorCode, message, *args)
    }
}
