package net.uiam.server.config

import jakarta.annotation.PostConstruct
import org.slf4j.LoggerFactory
import org.springframework.context.annotation.Configuration
import org.springframework.context.annotation.Import
import net.uiam.core.exception.UiamProblemCodes
import tech.zhenbei.unilibs.rest.web.UniExceptionControllerAdvice

/**
 * REST 错误契约（R6 problem+json）装配点：把 unilibs-rest 的
 * [UniExceptionControllerAdvice] 注册为全仓唯一异常出口（随 unilibs 5.2.2 换接，
 * 2026-10-31；参照 unilibs-rest 库出口形态）。库侧不自动
 * 装配、避免与宿主 advice 双注册——宿主显式引入。
 *
 * 同时把 [ErrorCodeEnum] 全量（SUCCESS 除外）注册进 [ProblemRegistry]：业务码
 * string = `errorCode.problemCode`（枚举名小写 snake_case），状态 = httpStatus，
 * 双语文案 = 枚举 message（暂以英文双位注册，本地化文案后续随码表治理补齐）。
 * 未注册码在库出口按网关原则兜底 502——业务码必须装配期全量注册，注册缺漏
 * 由 ProblemContractTest 守卫。
 *
 * 前身 `GlobalExceptionHandler`（`{code:int, msg}` 错误体）随本批退役；
 * `throwError` 自本批改抛 `ProblemException`（R7：int 码异常族退出响应路径，
 * `ErrorCodeEnum.code` 降级为日志/审计关联键）。
 */
@Configuration
@Import(UniExceptionControllerAdvice::class)
class UiamProblemContractConfiguration {

    private val logger = LoggerFactory.getLogger(UiamProblemContractConfiguration::class.java)

    @PostConstruct
    fun registerUiamProblemCodes() {
        UiamProblemCodes.registerAll()
        logger.info("[problem-contract] uiam 业务错误码已注册（problem+json 码表就绪）")
    }
}
