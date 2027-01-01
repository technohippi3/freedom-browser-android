package baby.freedom.mobile.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import okhttp3.mockwebserver.MockResponse
import okio.Buffer
import okio.ByteString.Companion.decodeBase64

/** A resolver's authenticated reply with these records, or "no such record", good for [ttl] seconds. */
internal fun hnsReply(owner: String, type: Int, records: List<ByteArray>, flags: Int = 0x81a0, ttl: Int = 60): MockResponse {
    val out = ByteArrayOutputStream()
    with(DataOutputStream(out)) {
        write(HnsDnsLink.query(owner, type))
        // The start of authority bounds how long an absence counts.
        for (data in records.ifEmpty { listOf(ByteArray(21) + ttl.toByte()) }) {
            writeShort(0xc00c)
            writeShort(if (records.isEmpty()) 6 else type)
            writeShort(1)
            writeInt(ttl)
            writeShort(data.size)
            write(data)
        }
    }
    val wire = out.toByteArray()
    wire[2] = (flags shr 8).toByte()
    wire[3] = flags.toByte()
    wire[if (records.isEmpty()) 9 else 7] = maxOf(records.size, 1).toByte()
    return MockResponse().setHeader("Content-Type", "application/dns-message").setBody(Buffer().write(wire))
}

/** What hnsd itself answers to [question], recorded on 1 January 2027 with its version 0cb70e56 on the live chain. */
internal fun recordedHnsdReply(question: ByteArray): ByteArray = hnsdReplies.first { reply ->
    reply.size > question.size && (12 until question.size).all { reply[it] == question[it] }
}

private val hnsdReplies = listOf(
    // _dnslink.s48 TXT
    "AACBoAABAAEAAAABCF9kbnNsaW5rA3M0OAAAEAABwAwAEAABAAABLABKSWRuc2xpbms9L2lwZnMvYmFmeWJlaWUzbjMzc2pxdW11aG4ybDN2ZW" +
        "NqZTJmNGJhdHJuM3g2cXR2ZHRqN3dkaDd4NHhmazZhZG0AACkQAAAAAAAAAA==",
    // s48 TXT
    "AACBoAABAAEAAAABA3M0OAAAEAABwAwAEAABAAABLABKSWRuc2xpbms9L2lwZnMvYmFmeWJlaWUzbjMzc2pxdW11aG4ybDN2ZWNqZTJmNGJhdH" +
        "JuM3g2cXR2ZHRqN3dkaDd4NHhmazZhZG0AACkQAAAAAAAAAA==",
    // _dnslink.firewallet TXT
    "AACBoAABAAAAAQABCF9kbnNsaW5rCmZpcmV3YWxsZXQAABAAAcAVAAYAAQAAABMALwNuczEJYXVzdHJhbGlhAANvcHMDaG5zAmF1AAAAAAEAAC" +
        "owAAAOEAAJOoAAAA4QAAApEAAAAAAAAAA=",
    // firewallet TXT
    "AACBoAABAAAAAQABCmZpcmV3YWxsZXQAABAAAcAMAAYAAQAAABMALwNuczEJYXVzdHJhbGlhAANvcHMDaG5zAmF1AAAAAAEAACowAAAOEAAJOo" +
        "AAAA4QAAApEAAAAAAAAAA=",
    // _443._tcp.firewallet TLSA
    "AACBoAABAAEAAAABBF80NDMEX3RjcApmaXJld2FsbGV0AAA0AAHADAA0AAEAAAAUACMDAQEyJeHfIplASmYXYtmYChH8kirc3XGBM3jYKK53S/" +
        "Fs1QAAKRAAAAAAAAAA",
    // firewallet A
    "AACBoAABAAEAAAABCmZpcmV3YWxsZXQAAAEAAcAMAAEAAQAAABQABGeYxXMAACkQAAAAAAAAAA==",
    // firewallet AAAA
    "AACBoAABAAAAAQABCmZpcmV3YWxsZXQAABwAAcAMAAYAAQAAABQALwNuczEJYXVzdHJhbGlhAANvcHMDaG5zAmF1AAAAAAEAACowAAAOEAAJOo" +
        "AAAA4QAAApEAAAAAAAAAA=",
    // _dnslink.nosuchname7f3a9 TXT
    "AACBowABAAAAAQABCF9kbnNsaW5rD25vc3VjaG5hbWU3ZjNhOQAAEAABAAAGAAEAAA4QABYAAHjRuDwAAAcIAAADhAAJOoAAAVGAAAApEAAAAA" +
        "AAAAA=",
    // nosuchname7f3a9 TXT
    "AACBowABAAAAAQABD25vc3VjaG5hbWU3ZjNhOQAAEAABAAAGAAEAAA4QABYAAHjRuDwAAAcIAAADhAAJOoAAAVGAAAApEAAAAAAAAAA=",
    // _443._tcp.nosuchname7f3a9 TLSA
    "AACBowABAAAAAQABBF80NDMEX3RjcA9ub3N1Y2huYW1lN2YzYTkAADQAAQAABgABAAAOEAAWAAB40bg8AAAHCAAAA4QACTqAAAFRgAAAKRAAAA" +
        "AAAAAA",
    // _dnslink.humbly TXT
    "AACBgAABAAAAAQABCF9kbnNsaW5rBmh1bWJseQAAEAABAAAGAAEAAA4QABYAAHjRuDwAAAcIAAADhAAJOoAAAVGAAAApEAAAAAAAAAA=",
    // _dnslink.forever TXT
    "AACBggABAAAAAAABCF9kbnNsaW5rB2ZvcmV2ZXIAABAAAQAAKRAAAAAAAAAA",
).map { it.decodeBase64()!!.toByteArray() }
