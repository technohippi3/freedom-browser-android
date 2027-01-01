package baby.freedom.mobile.node

import java.io.File
import java.nio.ByteBuffer
import okio.ByteString.Companion.decodeHex
import okio.ByteString.Companion.toByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Test

class HnsdTest {
    private val shipped = File("src/main/assets/hns/${Hnsd.STATE}").readBytes()
    private fun at(height: Int) = shipped.clone().also { ByteBuffer.wrap(it).putInt(5, height) }

    @Test fun theShippedStartIsOneThatHnsdWrote() {
        // The network's magic number and the file's version, then a height of which hnsd keeps the headers.
        assertEquals("5b6ef2d300", shipped.toByteString(0, 5).hex())
        assertEquals(0, ByteBuffer.wrap(shipped).getInt(5) % 2_000)
        assertEquals(35_441, shipped.size)
    }

    @Test fun theLaterStartCounts() {
        // None yet, one cut off as its process ended, one of another kind, and one from before an update of the app.
        for (saved in listOf(null, shipped.copyOf(99), at(9_000_000).also { it[4] = 1 }, at(200_000))) assertSame(shipped, Hnsd.newerStart(shipped, saved))
        for (saved in listOf(shipped.clone(), at(9_000_000))) assertNull(Hnsd.newerStart(shipped, saved))
    }

    @Test fun hnsdTellsAboutItself() {
        // Recorded from hnsd 0cb70e56.
        val replies = mapOf(
            "false" to "0000840000010001000000000673796e63656405636861696e04686e73640000100004c00c001000040000000000060566616c7365",
            "true" to "0000840000010001000000000673796e63656405636861696e04686e73640000100004c00c001000040000000000050474727565",
            "0.993202" to "0000840000010001000000000870726f677265737305636861696e04686e73640000100004c00c0010000400000000000908302e393933323032",
        )
        for ((text, reply) in replies) assertEquals(text, Hnsd.statusText(reply.decodeHex().toByteArray()))
        val question = Hnsd.statusQuestion("synced").toByteString()
        assertEquals("000000000001000000000000", question.substring(0, 12).hex())
        assertEquals(replies.getValue("true").decodeHex().substring(12, question.size), question.substring(12))
        assertNull(Hnsd.statusText(ByteArray(12)))
    }

    @Test fun anAnswerMayBeLongerThan512Bytes() {
        val question = "000001200001000000000000037334380000100001"
        val asked = Hnsd.withLongAnswer(question.decodeHex().toByteArray()).toByteString()
        assertEquals("0000012000010000000000010373343800001000010000291000000000000000", asked.hex())
    }
}
