package net.uiam.metadata.attribute.domain.enums

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class AttributeEnumsTest {
    @Test
    fun `category roundtrip`() {
        assertEquals(AttributeCategoryEnum.LABEL, AttributeCategoryEnum.fromCode("label"))
        assertEquals(AttributeCategoryEnum.CUSTOM, AttributeCategoryEnum.fromCode("custom"))
        assertNull(AttributeCategoryEnum.fromCode("basic"))
        assertNull(AttributeCategoryEnum.fromCode(null))
    }

    @Test
    fun `value type roundtrip`() {
        assertEquals(AttributeValueTypeEnum.MULTISELECT, AttributeValueTypeEnum.fromCode("multiselect"))
        assertNull(AttributeValueTypeEnum.fromCode("boolean"))
    }
}
