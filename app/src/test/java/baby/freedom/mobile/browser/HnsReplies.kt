package baby.freedom.mobile.browser

import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import okhttp3.mockwebserver.MockResponse
import okio.Buffer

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
