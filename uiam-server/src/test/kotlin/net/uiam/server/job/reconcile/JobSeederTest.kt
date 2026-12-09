package net.uiam.server.job.reconcile

import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import org.mockito.Mockito
import org.springframework.boot.DefaultApplicationArguments
import net.uiam.job.job.JobDefinitionKind
import net.uiam.job.job.JobDefinitionSeed
import net.uiam.job.job.JobSeedContributor
import net.uiam.job.repository.JobDefinitionRepository
import net.uiam.job.repository.JobDefinitionRepository.JobDefinitionDraft

/**
 * 种子导入器单测：insert-if-absent（永不 UPDATE）、重复声明 fail-fast、cron 归一入库。
 */
class JobSeederTest {

    private val definitionRepository = Mockito.mock(JobDefinitionRepository::class.java)

    private val capturedDrafts = mutableListOf<JobDefinitionDraft>()

    private fun stubInsertCapturing() {
        Mockito.`when`(definitionRepository.insert(Mockito.argThat<JobDefinitionDraft> { true } ?: JobDefinitionDraft(handlerName = "fallback", kind = "cron")))
            .thenAnswer {
                @Suppress("UNCHECKED_CAST")
                capturedDrafts.add(it.arguments[0] as JobDefinitionDraft)
                null
            }
    }

    private fun seed(handler: String, cron: String = "0 5 * * * ?") = JobDefinitionSeed(
        handlerName = handler, displayName = "演示-$handler", kind = JobDefinitionKind.CRON, cron = cron,
    )

    private fun contributor(vararg seeds: JobDefinitionSeed): JobSeedContributor = object : JobSeedContributor {
        override fun seeds(): List<JobDefinitionSeed> = seeds.toList()
    }

    @Test
    fun `已存在的 handler 跳过不覆盖（console 手改永远赢）`() {
        Mockito.`when`(definitionRepository.existsByHandlerName("aJobHandler")).thenReturn(true)
        Mockito.`when`(definitionRepository.existsByHandlerName("bJobHandler")).thenReturn(false)

        stubInsertCapturing()

        JobSeeder(listOf(contributor(seed("aJobHandler"), seed("bJobHandler"))), definitionRepository)
            .run(DefaultApplicationArguments())
        org.junit.jupiter.api.Assertions.assertEquals(
            listOf("bJobHandler"), capturedDrafts.map { it.handlerName },
            "已存在跳过、只插入缺失者（console 手改永远赢）"
        )
    }

    @Test
    fun `cron 入库前归一化 dom 双星`() {
        Mockito.`when`(definitionRepository.existsByHandlerName(Mockito.anyString())).thenReturn(false)

        stubInsertCapturing()

        JobSeeder(listOf(contributor(seed("aJobHandler", cron = "0 5 * * * *"))), definitionRepository)
            .run(DefaultApplicationArguments())
        org.junit.jupiter.api.Assertions.assertEquals("0 5 * * * ?", capturedDrafts.single().cron)
        org.junit.jupiter.api.Assertions.assertEquals("seed", capturedDrafts.single().createdBy)
    }

    @Test
    fun `同 handler 双 contributor 重复声明启动 fail-fast`() {
        assertThrows(IllegalStateException::class.java) {
            JobSeeder(
                listOf(contributor(seed("dupHandler")), contributor(seed("dupHandler"))),
                definitionRepository,
            )
        }
    }

    @Test
    fun `种子 cron 非法在 run 时抛出`() {
        val seeder = JobSeeder(listOf(contributor(seed("badJobHandler", cron = "not a cron"))), definitionRepository)
        Mockito.`when`(definitionRepository.existsByHandlerName(Mockito.anyString())).thenReturn(false)
        assertThrows(IllegalArgumentException::class.java) { seeder.run(DefaultApplicationArguments()) }
    }
}
