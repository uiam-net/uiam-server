package net.uiam.server.runner

import org.slf4j.LoggerFactory
import org.springframework.boot.ApplicationArguments
import org.springframework.boot.ApplicationRunner
import org.springframework.stereotype.Component
import net.uiam.core.config.IdGenerationProperties
import net.uiam.core.service.system.UuidBackfillService

@Component
class UuidBackfillRunner(
    private val properties: IdGenerationProperties,
    private val uuidBackfillService: UuidBackfillService
) : ApplicationRunner {

    private val logger = LoggerFactory.getLogger(UuidBackfillRunner::class.java)

    override fun run(args: ApplicationArguments) {
        if (!properties.backfillEnabled) {
            return
        }

        logger.info("UUID backfill started, batch size={}", properties.backfillBatchSize)
        val result = uuidBackfillService.backfillAll(properties.backfillBatchSize)
        logger.info("UUID backfill finished: {}", result)
    }
}
