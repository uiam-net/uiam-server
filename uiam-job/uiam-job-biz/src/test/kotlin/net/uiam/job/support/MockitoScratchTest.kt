package net.uiam.job.support

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import net.uiam.job.repository.JobTriggerRequestRepository
import java.time.LocalDateTime

/**
 * Mockito 匹配器行为最小复现（诊断用）：
 * stub 侧 anyString/any 兜底可用；verify 侧 eq(...) 在 Kotlin 非空参数上触发
 * "eq(...) must not be null" NPE（Mockito 5.23 + Kotlin 2.4 组合），
 * 结论：参数断言走「stub 捕获实参」模式。
 */
class MockitoScratchTest {

    private fun anyTime(): LocalDateTime = Mockito.any() ?: LocalDateTime.now()

    @Test
    fun `stub 捕获实参模式可用`() {
        val repo = Mockito.mock(JobTriggerRequestRepository::class.java)
        val captured = mutableListOf<Array<Any?>>()
        Mockito.`when`(
            repo.insert(Mockito.anyString(), Mockito.any(), Mockito.anyString(), anyTime())
        ).thenAnswer {
            captured.add(it.arguments)
            null
        }

        repo.insert("h", "7", "u", LocalDateTime.now())

        assertEquals(1, captured.size)
        assertEquals(listOf("h", "7", "u"), captured[0].take(3).toList())
    }
}
