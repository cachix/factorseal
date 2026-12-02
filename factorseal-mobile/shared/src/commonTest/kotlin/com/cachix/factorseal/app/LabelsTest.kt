package com.cachix.factorseal.app

import com.cachix.factorseal.core.Field
import com.cachix.factorseal.core.FieldType
import com.cachix.factorseal.core.Item
import com.cachix.factorseal.core.Kind
import com.cachix.factorseal.core.Section
import kotlinx.serialization.json.JsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class LabelsTest {
    private fun item(
        kind: Kind,
        vararg fields: Field,
    ) = Item("id", kind, "Title", favorite = false, sections = listOf(Section("main", "Main", fields.toList())))

    private fun text(
        id: String,
        label: String,
        value: String,
    ) = Field(id, label, FieldType.Text, concealed = false, filled = value.isNotEmpty(), value = JsonPrimitive(value))

    @Test
    fun cardNumbersAreGroupedInFoursAndHiddenToTheLastFour() {
        assertEquals("4111 1111 1111 4242", groupedCardNumber("4111111111114242"))
        assertEquals("3782 8224 6310 005", groupedCardNumber("3782-822463-10005"))
        assertEquals("•••• •••• •••• 4242", maskedCardNumber("4242"))
    }

    @Test
    fun cardsShowTheirEndingAndOneExpiryRow() {
        val number = Field("number", "Card number", FieldType.CardNumber, concealed = true, filled = true, ending = "4242")
        val card = item(Kind.Card, number, text("expMonth", "Expiry month", "8"), text("expYear", "Expiry year", "2029"))
        assertEquals("4242", card.cardEnding())
        assertEquals("08/29", card.joinedExpiry())
        assertEquals("12/31", expiry("12", "31"))
        assertNull(item(Kind.Card, number, text("expMonth", "Expiry month", "8")).joinedExpiry())
        val other = card.copy(kind = Kind.Generic)
        assertNull(other.cardEnding())
        assertNull(other.joinedExpiry())
    }

    @Test
    fun onlySshKeysHaveAPublicKeyRow() {
        val publicKey = text("public-key", "Public key", "ssh-ed25519 AAAA")
        val custom = text("custom-0", "public key", "ssh-ed25519 AAAA")
        val key = item(Kind.SshKey, publicKey, custom)
        assertTrue(key.isPublicKey(publicKey))
        assertTrue(key.isPublicKey(custom))
        assertFalse(key.isPublicKey(text("passphrase", "Passphrase", "x")))
        assertFalse(item(Kind.SecureNote, publicKey).isPublicKey(publicKey))
    }
}
