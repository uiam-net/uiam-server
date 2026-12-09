package net.uiam.core.service.security

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.springframework.core.env.Environment
import java.util.function.Predicate

/**
 * [SecretEncryptionService] 单测（integration-scenarios 080）。
 *
 * 主密钥经 system property 注入（服务读取顺序 env > system property），
 * 不依赖 Spring 上下文。
 */
class SecretEncryptionServiceTest {

    /** 最小 Environment 桩：仅提供 activeProfiles */
    private class StubEnvironment(private val profiles: Array<String>) : Environment {
        override fun getActiveProfiles(): Array<String> = profiles
        override fun getDefaultProfiles(): Array<String> = emptyArray()
        override fun acceptsProfiles(vararg profiles: String): Boolean = false
        override fun acceptsProfiles(profiles: org.springframework.core.env.Profiles): Boolean = false
        override fun containsProperty(key: String): Boolean = false
        override fun resolvePlaceholders(text: String): String = text
        override fun resolveRequiredPlaceholders(text: String): String = text
        override fun getProperty(key: String): String? = null
        override fun getProperty(key: String, defaultValue: String): String = defaultValue
        override fun <T : Any> getProperty(key: String, targetType: Class<T>): T? = null
        override fun <T : Any> getProperty(key: String, targetType: Class<T>, defaultValue: T): T = defaultValue
        override fun getRequiredProperty(key: String): String = ""
        override fun <T : Any> getRequiredProperty(key: String, targetType: Class<T>): T =
            throw IllegalStateException("unsupported")
    }

    @Test
    fun `round-trip encrypt then decrypt returns original plaintext`() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-roundtrip")
        val service = SecretEncryptionService(StubEnvironment(emptyArray()))

        val secret = "-----BEGIN PRIVATE KEY-----\nMIIFake...\n-----END PRIVATE KEY-----"
        val cipher = service.encrypt(secret)

        assertTrue(cipher.startsWith("enc:v1:"), "密文应带版本前缀: ${cipher.take(10)}")
        assertNotEquals(secret, cipher)
        assertEquals(secret, service.decrypt(cipher))
    }

    @Test
    fun `same plaintext encrypts to different ciphertexts (random IV)`() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-iv")
        val service = SecretEncryptionService(StubEnvironment(emptyArray()))

        val c1 = service.encrypt("same-secret")
        val c2 = service.encrypt("same-secret")

        assertNotEquals(c1, c2)
        assertEquals(service.decrypt(c1), service.decrypt(c2))
    }

    @Test
    fun `decryptIfEncrypted passes legacy plaintext through unchanged`() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-legacy")
        val service = SecretEncryptionService(StubEnvironment(emptyArray()))

        val legacy = "-----BEGIN PRIVATE KEY-----\nlegacy plaintext\n-----END PRIVATE KEY-----"
        assertEquals(legacy, service.decryptIfEncrypted(legacy))
        assertNull(service.decryptIfEncrypted(null))
        assertFalse(service.isEncrypted(legacy))
        assertTrue(service.isEncrypted(service.encrypt("x")))
    }

    @Test
    fun `tampered ciphertext fails authentication (GCM integrity)`() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-tamper")
        val service = SecretEncryptionService(StubEnvironment(emptyArray()))

        val cipher = service.encrypt("sensitive")
        val tampered = cipher.dropLast(2) + // 破坏密文尾部
            if (cipher.takeLast(2) == "AA") "BB" else "AA"

        assertThrows(IllegalArgumentException::class.java) { service.decrypt(tampered) }
    }

    @Test
    fun `decrypt with a different master key fails`() {
        System.setProperty("UIAM_MASTER_KEY", "test-master-key-a")
        val serviceA = SecretEncryptionService(StubEnvironment(emptyArray()))
        val cipher = serviceA.encrypt("sensitive")

        System.setProperty("UIAM_MASTER_KEY", "test-master-key-b-different")
        val serviceB = SecretEncryptionService(StubEnvironment(emptyArray()))

        assertThrows(IllegalArgumentException::class.java) { serviceB.decrypt(cipher) }
    }

    @Test
    fun `prod profile without master key fails fast`() {
        System.clearProperty("UIAM_MASTER_KEY")

        assertThrows(IllegalStateException::class.java) {
            SecretEncryptionService(StubEnvironment(arrayOf("prod")))
        }
    }
}
