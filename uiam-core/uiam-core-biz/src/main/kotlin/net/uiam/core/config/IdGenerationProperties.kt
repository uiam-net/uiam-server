package net.uiam.core.config

import org.springframework.boot.context.properties.ConfigurationProperties
import org.springframework.stereotype.Component
import java.time.Instant

@Component
@ConfigurationProperties(prefix = "uiam.id")
data class IdGenerationProperties(
    var workerId: Long = 1,
    var epoch: Instant = Instant.parse("2026-01-01T00:00:00Z"),
    var backfillEnabled: Boolean = false,
    var backfillBatchSize: Int = 500
)
