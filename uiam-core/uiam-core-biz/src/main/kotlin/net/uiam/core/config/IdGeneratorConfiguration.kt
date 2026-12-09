package net.uiam.core.config

import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration
import tech.zhenbei.unilibs.common.util.id.SnowflakeIdGenerator

/**
 * ID 生成器 Spring 装配。
 *
 * [SnowflakeIdGenerator] 本身是 unilibs 的纯算法类（无 @Component），
 * 在此根据 [IdGenerationProperties] 装配为 Spring bean，供构造器注入。
 *
 * @author UIAM Team
 */
@Configuration
class IdGeneratorConfiguration {

    @Bean
    fun snowflakeIdGenerator(props: IdGenerationProperties): SnowflakeIdGenerator =
        SnowflakeIdGenerator(workerId = props.workerId, epoch = props.epoch)
}
