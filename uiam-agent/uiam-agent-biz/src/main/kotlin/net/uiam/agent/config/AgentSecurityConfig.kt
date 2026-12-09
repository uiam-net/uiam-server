package net.uiam.agent.config

import org.springframework.boot.context.properties.EnableConfigurationProperties
import org.springframework.context.annotation.Configuration
import net.uiam.agent.security.DecisionProperties
import net.uiam.agent.security.McpSecurityProperties

@Configuration
@EnableConfigurationProperties(McpSecurityProperties::class, DecisionProperties::class)
class AgentSecurityConfig
