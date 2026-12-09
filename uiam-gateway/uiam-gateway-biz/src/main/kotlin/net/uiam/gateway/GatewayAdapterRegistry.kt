package net.uiam.gateway

import org.springframework.stereotype.Service
import net.uiam.gateway.api.GatewayAdapter

/** 适配器注册表：Spring 自动收集所有 GatewayAdapter bean；重复 id 启动即失败。 */
@Service
class GatewayAdapterRegistry(adapters: List<GatewayAdapter>) {

    private val byId: Map<String, GatewayAdapter>

    init {
        val duplicates = adapters.groupBy { it.id }.filterValues { it.size > 1 }.keys
        // fail-fast（brief 测试用例契约 IllegalStateException；check 抛 ISE，
        // require 抛 IAE 与用例不符——适配器列表来自 DI 而非调用方实参，check 亦更贴切）
        check(duplicates.isEmpty()) { "重复的网关适配器 id: $duplicates" }
        byId = adapters.associateBy { it.id }
    }

    fun list(): List<GatewayAdapter> = byId.values.sortedBy { it.id }

    fun get(id: String): GatewayAdapter? = byId[id]
}
