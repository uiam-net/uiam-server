package net.uiam.server.liquibase

import java.nio.file.Files
import java.nio.file.Path
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * 应用模板种子契约（spec 2026-09-08 §二矩阵/§七清单）：
 * data/08-init-app-templates.yaml 必须双库双 changeSet（MySQL INSERT IGNORE + 1/0 布尔，
 * PG ON CONFLICT (code) DO NOTHING + TRUE/FALSE 布尔），11 个模板 code 齐全，
 * 每模板 protocol/enabled/default_paths/config_schema/docs_url 与 spec §二/§七逐条一致。
 */
class AppTemplateSeedContractTest {

    private val root: Path = javaClass.classLoader
        .getResource("db/changelog/db.changelog-master.yaml")
        ?.let { Path.of(it.toURI()).parent }
        ?: error("changelog not on classpath")

    private val seed: Path = root.resolve("data/08-init-app-templates.yaml")

    // 11 个模板 code（spec §七；Atlassian 一行拆 confluence-dc/jira-dc 两条，共 11 行）
    private val codes = listOf(
        "gitlab", "gitea", "grafana", "jenkins", "nextcloud", "outline",
        "feishu", "dingtalk", "confluence-dc", "jira-dc", "github-ec"
    )

    // protocol + enabled 硬契约（8 个 P1 模板启用；3 个 SAML 占位停用，P2 转正）
    private val protocolAndEnabled = mapOf(
        "gitlab" to ("OIDC" to true),
        "gitea" to ("OIDC" to true),
        "grafana" to ("OIDC" to true),
        "jenkins" to ("OIDC" to true),
        "nextcloud" to ("OIDC" to true),
        "outline" to ("OIDC" to true),
        "feishu" to ("LINK" to true),
        "dingtalk" to ("LINK" to true),
        "confluence-dc" to ("SAML" to false),
        "jira-dc" to ("SAML" to false),
        "github-ec" to ("SAML" to false)
    )

    // default_paths 精确 JSON（spec §二矩阵关键路径；{占位} 实例化时以 config 值渲染）
    private val defaultPaths = mapOf(
        "gitlab" to """{"redirectUri":"/users/auth/{appName}/callback"}""",
        "gitea" to """{"redirectUri":"/user/oauth2/{appName}/callback"}""",
        "grafana" to """{"redirectUri":"/login/generic_oauth"}""",
        "jenkins" to """{"acs":"{domain}/securityRealm/finishLogin","entityId":"{domain}/securityRealm/finishLogin","metadata":"{domain}/securityRealm/metadata"}""",
        "nextcloud" to """{"redirectUri":"/index.php/apps/user_oidc/redirect"}""",
        "outline" to """{"redirectUri":"/auth/oidc.callback"}""",
        "feishu" to """{"launchUrl":"{workbenchUrl}"}""",
        "dingtalk" to """{"launchUrl":"{workbenchUrl}"}""",
        "confluence-dc" to """{"acs":"{domain}/plugins/servlet/saml/auth","entityId":"{domain}"}""",
        "jira-dc" to """{"acs":"{domain}/plugins/servlet/saml/auth","entityId":"{domain}"}""",
        "github-ec" to """{"acs":"{domain}/orgs/{org}/saml/consume","entityId":"https://github.com/enterprises/{slug}"}"""
    )

    // docs_url（spec §二官方文档 sources，protocol 对应文档）
    private val docsUrls = mapOf(
        "gitlab" to "https://docs.gitlab.com/administration/auth/oidc/",
        "gitea" to "https://docs.gitea.com/administration/authentication/",
        "grafana" to "https://grafana.com/docs/grafana/latest/setup-grafana/configure-access/configure-authentication/",
        "jenkins" to "https://plugins.jenkins.io/oic-auth/",
        "nextcloud" to "https://docs.nextcloud.com/server/stable/admin_manual/configuration_user/user_auth_oidc.html",
        "outline" to "https://docs.getoutline.com/s/hosting/doc/oidc-8CPBm6uC0I",
        "feishu" to "https://www.larksuite.com/hc/zh-CN/articles/360048487935",
        "dingtalk" to "https://open.dingtalk.com/document/orgapp-server/sso-overview",
        "confluence-dc" to "https://confluence.atlassian.com/enterprise/saml-single-sign-on-for-atlassian-data-center-applications-857050705.html",
        "jira-dc" to "https://confluence.atlassian.com/enterprise/saml-single-sign-on-for-atlassian-data-center-applications-857050705.html",
        "github-ec" to "https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/saml-configuration-reference"
    )

    // config_schema 必含键（console 动态表单 / launch 渲染消费；均 required）
    private val requiredConfigKeys = mapOf(
        "gitlab" to listOf("domain", "appName"),
        "gitea" to listOf("domain", "appName"),
        "grafana" to listOf("domain"),
        "jenkins" to listOf("domain"),
        "nextcloud" to listOf("domain"),
        "outline" to listOf("domain"),
        "feishu" to listOf("workbenchUrl"),
        "dingtalk" to listOf("workbenchUrl"),
        "confluence-dc" to listOf("domain"),
        "jira-dc" to listOf("domain"),
        "github-ec" to listOf("domain", "org", "slug")
    )

    // appName 带默认值 oidc（gitlab/gitea omniauth/OAuth2 provider 名）
    private val configDefaults = mapOf("gitlab" to "oidc", "gitea" to "oidc")

    @Test
    fun `种子文件存在且声明 mysql 与 pg 双 changeSet`() {
        assertTrue(Files.exists(seed), "缺少 data/08-init-app-templates.yaml")
        val content = seed.toFile().readText()
        assertTrue(content.contains("id: data-app-templates-init-mysql"), "缺少 mysql changeSet")
        assertTrue(content.contains("id: data-app-templates-init-pg"), "缺少 pg changeSet")
    }

    @Test
    fun `双分支守卫与写法符合 data README 双库约定`() {
        val (mysql, pg) = sections()
        assertTrue(mysql.contains("onFail: MARK_RAN") && mysql.contains("type: mysql"), "mysql 分支缺 onFail MARK_RAN + dbms mysql 守卫")
        assertTrue(mysql.contains("INSERT IGNORE INTO uiam_app_templates"), "mysql 分支应使用 INSERT IGNORE")
        assertTrue(!mysql.contains("ON CONFLICT"), "mysql 分支不应出现 ON CONFLICT")
        assertTrue(pg.contains("onFail: MARK_RAN") && pg.contains("type: postgresql"), "pg 分支缺 onFail MARK_RAN + dbms postgresql 守卫")
        assertTrue(pg.contains("INSERT INTO uiam_app_templates"), "pg 分支应使用普通 INSERT")
        assertTrue(pg.contains("ON CONFLICT (code) DO NOTHING"), "pg 分支应使用 ON CONFLICT (code) DO NOTHING")
        // 布尔约定：MySQL 写 1/0，PG 写 TRUE/FALSE
        assertTrue(!Regex("""\b(TRUE|FALSE)\b""").containsMatchIn(mysql), "mysql 分支布尔应写 1/0 而非 TRUE/FALSE")
        assertTrue(Regex("""[01]\)[,;]""").containsMatchIn(mysql), "mysql 分支行尾布尔应为 1/0")
        assertTrue(Regex("""(TRUE|FALSE)\)[,;]""").containsMatchIn(pg), "pg 分支行尾布尔应为 TRUE/FALSE")
    }

    @Test
    fun `11 个模板在双分支各一行且 protocol enabled paths schema docs 逐条一致`() {
        listOf("mysql" to sections().first, "pg" to sections().second).forEach { (branch, section) ->
            val rows = parseRows(section)
            assertEquals(codes.toSet(), rows.keys, "$branch 分支模板 code 集合应与 spec §七一致（共 11 条）")
            codes.forEach { code ->
                val (body, enabledLiteral) = rows.getValue(code)
                val (protocol, enabled) = protocolAndEnabled.getValue(code)
                assertTrue(body.contains("'$protocol'"), "[$branch] $code protocol 应为 $protocol")
                assertEquals(
                    when {
                        enabled && branch == "mysql" -> "1"
                        !enabled && branch == "mysql" -> "0"
                        enabled -> "TRUE"
                        else -> "FALSE"
                    },
                    enabledLiteral,
                    "[$branch] $code enabled 应为 $enabled"
                )
                assertTrue(body.contains("'${defaultPaths.getValue(code)}'"), "[$branch] $code default_paths 应为 spec §二矩阵值")
                assertTrue(body.contains("'${docsUrls.getValue(code)}'"), "[$branch] $code docs_url 应指向 spec §二官方文档")
                requiredConfigKeys.getValue(code).forEach { key ->
                    assertTrue(
                        Regex("""\{"key":"$key","label":"[^"]+","type":"string","required":true""").containsMatchIn(body),
                        "[$branch] $code config_schema 应含 required 字段 $key"
                    )
                }
                configDefaults[code]?.let { default ->
                    assertTrue(body.contains(""""key":"appName"""") && body.contains(""""default":"$default""""),
                        "[$branch] $code config_schema 的 appName 应带 default=$default")
                }
            }
        }
    }

    @Test
    fun `99-data-init 应在平台级目录种子段 include 08`() {
        val orchestrator = root.resolve("indexes/99-data-init.yaml").toFile().readText()
        assertTrue(orchestrator.contains("db/changelog/data/08-init-app-templates.yaml"), "99-data-init 应 include 08-init-app-templates.yaml")
        assertTrue(
            orchestrator.indexOf("08-init-app-templates.yaml") in
                (orchestrator.indexOf("07-init-system-configs.yaml") + 1)..orchestrator.indexOf("10-init-space-menus.yaml"),
            "08 include 应位于平台级目录种子段（07 之后、菜单 10 之前）"
        )
    }

    // ---------- helpers ----------

    /** 按 pg changeSet id 切分文件为 mysql/pg 两段。 */
    private fun sections(): Pair<String, String> {
        val content = seed.toFile().readText()
        val pgStart = content.indexOf("id: data-app-templates-init-pg")
        assertTrue(pgStart > 0, "缺少 pg changeSet id: data-app-templates-init-pg")
        return content.substring(0, pgStart) to content.substring(pgStart)
    }

    /** 解析 VALUES 行（允许 YAML 块标量缩进）：'code', <body>, <enabled 布尔字面量>。mysql 布尔 1/0，pg 布尔 TRUE/FALSE。 */
    private fun parseRows(section: String): Map<String, Pair<String, String>> =
        Regex("""^[ \t]*\('([a-z-]+)', (.*), ([01]|TRUE|FALSE)\)[,;]?$""", RegexOption.MULTILINE)
            .findAll(section)
            .associate { it.groupValues[1] to (it.groupValues[2] to it.groupValues[3]) }
}
