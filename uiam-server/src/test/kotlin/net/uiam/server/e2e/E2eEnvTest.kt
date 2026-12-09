package net.uiam.server.e2e

import org.junit.jupiter.api.Test
import kotlin.test.assertEquals

class E2eEnvTest {

    @Test
    fun `postgres url without currentSchema resolves to public`() =
        assertEquals("public", E2eEnv.liquibaseSchema("jdbc:postgresql://h:5432/uiam_e2e_pg?stringtype=unspecified"))

    @Test
    fun `postgres url with currentSchema takes first schema`() =
        assertEquals("uiam", E2eEnv.liquibaseSchema("jdbc:postgresql://h:5432/db?currentSchema=uiam,public&stringtype=unspecified"))

    @Test
    fun `mysql url resolves to database name`() =
        assertEquals("uiam_e2e_mysql", E2eEnv.liquibaseSchema("jdbc:mysql://h:13306/uiam_e2e_mysql?useSSL=false&allowPublicKeyRetrieval=true"))

    @Test
    fun `driver follows url prefix`() {
        assertEquals("org.postgresql.Driver", E2eEnv.driverClassName("jdbc:postgresql://h/db"))
        assertEquals("com.mysql.cj.jdbc.Driver", E2eEnv.driverClassName("jdbc:mysql://h/db"))
    }
}
