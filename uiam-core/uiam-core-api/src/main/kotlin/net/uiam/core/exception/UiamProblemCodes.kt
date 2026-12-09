package net.uiam.core.exception

import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.rest.problem.Bilingual
import tech.zhenbei.unilibs.rest.problem.ProblemRegistry

/**
 * uiam 业务错误码 → unilibs-rest ProblemRegistry 的装配注册器（R6/R7，2026-10-31）。
 *
 * 单一事实源是 [ErrorCodeEnum]：problem code = 枚举名小写（[ErrorCodeEnum.problemCode]），
 * 状态 = httpStatus，双语文案 = 枚举 message（暂以英文双位注册，本地化随码表治理补齐）。
 * 注册幂等（覆盖写），生产装配与模块单测均可安全调用——未注册码在错误出口按
 * 网关原则兜底 502，模块单测不先注册则 statusForCode 断言不成立。
 *
 * 生产装配点：uiam-server 的 `UiamProblemContractConfiguration`（@PostConstruct 调用）。
 */
object UiamProblemCodes {

    /** 全量注册（SUCCESS 除外）。幂等：重复调用覆盖写。 */
    fun registerAll() {
        ErrorCodeEnum.entries
            .filter { it != ErrorCodeEnum.SUCCESS }
            .forEach { code ->
                ProblemRegistry.registerProblem(
                    code.problemCode,
                    code.httpStatus,
                    title = Bilingual(code.message, code.message),
                    detail = Bilingual(code.message, code.message),
                )
            }
    }
}
