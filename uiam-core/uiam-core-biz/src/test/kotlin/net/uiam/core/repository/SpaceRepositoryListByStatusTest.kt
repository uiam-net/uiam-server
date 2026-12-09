package net.uiam.core.repository

import org.jooq.SQLDialect
import org.jooq.impl.DSL
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import net.uiam.core.domain.enums.ErrorCodeEnum
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator
import tech.zhenbei.unilibs.rest.problem.ProblemException
import java.time.Instant
import kotlin.test.assertEquals

/**
 * [SpaceRepository.listSpacesByStatus] 的错误契约测试（R18 第二波）。
 *
 * 回归保护：`GET /spaces/status/{status}` 路径变量直达本方法，非法 status
 * 原抛裸 IllegalArgumentException（`无效的状态: …`）→ 统一错误出口无映射 → HTTP 500；
 * 换接 `throwError(INVALID_PARAMETER, …)` 后调用方拿到 400 problem+json。
 * 本测试不连库：非法分支在任何 SQL 装配之前抛出，DSLContext 用无副作用 mock 形态即可。
 *
 * @author UIAM Team
 * @since 2026-12-02
 */
@DisplayName("SpaceRepository.listSpacesByStatus 非法 status 错误契约")
class SpaceRepositoryListByStatusTest {

    @Test
    @DisplayName("非法 status → invalid_parameter / 非法参数中性文案")
    fun `invalid status throws invalid_parameter problem`() {
        val repo = SpaceRepository(DSL.using(SQLDialect.MYSQL), SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")))

        val ex = assertThrows<ProblemException> {
            repo.listSpacesByStatus(9L, "not-a-status")
        }
        assertEquals(ErrorCodeEnum.INVALID_PARAMETER.problemCode, ex.code)
    }

    @Test
    @DisplayName("合法 status（大小写不敏感）继续走查询路径（此处不连库，仅验证不再抛裸参数错）")
    fun `valid status passes the status guard`() {
        val repo = SpaceRepository(DSL.using(SQLDialect.MYSQL), SnowflakeIdGenerator(1, Instant.parse("2026-01-01T00:00:00Z")))

        // ACTIVE 合法：守卫通过后进入 SQL 装配（无连接时由 jOOQ 抛连接类异常，而非 INVALID_PARAMETER）
        val ex = assertThrows<Exception> { repo.listSpacesByStatus(9L, "ACTIVE") }
        assertEquals(false, ex is ProblemException, "合法 status 不得被参数守卫拒绝：${ex.message}")
    }
}
