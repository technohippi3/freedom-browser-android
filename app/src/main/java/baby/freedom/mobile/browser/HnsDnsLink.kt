package baby.freedom.mobile.browser

import baby.freedom.mobile.ens.Base32
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/** Only a name explicitly entered by the user. Never treat a bare word as HNS. */
internal object HnsDnsLink {
    fun allowed(privateTab: Boolean, tor: Boolean, externalIpfs: Boolean) =
        !privateTab && !tor && !externalIpfs

    private const val LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    private val labels = Regex("$LABEL(?:\\.$LABEL)*")

    // With `_dnslink.` in front, the name still has to fit into the 255 bytes of a DNS question.
    private const val MAX_HOST = 244

    private fun isHost(name: String) = name.length <= MAX_HOST && labels.matches(name)

    // Special-use, local-network and Freedom names. The desktop browser refuses the same ones.
    private val reserved = setOf(
        "alt", "arpa", "example", "invalid", "localhost", "local", "onion", "test",
        "corp", "home", "mail", "internal", "intranet", "lan", "localdomain", "private", "i2p",
        "eth", "box", "wei", "gwei", "tez", "ens", "wns", "gns",
        "freedom", "hns", "bzz", "ipfs", "ipns", "rad", "web3",
    )

    // `hns: what is it` stays a search.
    private val scheme = Regex("""\s*hns:(?!\s+[^\s/\\]).*""", setOf(RegexOption.IGNORE_CASE, RegexOption.DOT_MATCHES_ALL))

    fun claims(text: String) = scheme.matches(text)

    /** The name to look up, and the path, query and fragment to open there (empty for the front page). */
    data class Address(val host: String, val tail: String = "")

    /** `null` when [text] is malformed, or its last label belongs to the ordinary DNS or to Freedom. */
    fun address(text: String): Address? {
        val value = text.trim()
        if (!value.startsWith("hns://", ignoreCase = true)) return null
        val rest = value.substring(6)
        val end = rest.indexOfAny(charArrayOf('/', '?', '#')).let { if (it < 0) rest.length else it }
        // Before lowercase(), which turns the Kelvin sign into an ASCII k.
        if ((0 until end).any { rest[it].code !in 33..126 }) return null
        val host = rest.substring(0, end).lowercase()
        // 192.0.2.1 is an IP address, although `1` can be a Handshake name.
        if (!isHost(host) || ('.' in host && host.all { it == '.' || it in '0'..'9' })) return null
        val root = host.substringAfterLast('.')
        if (root in reserved || PublicSuffixList.isIcannTld(root)) return null
        // ASCII only, so that the confirmation can't show another order than the one it opens.
        val tail = rest.substring(end).encodeToByteArray()
            .joinToString("") {
                val octet = it.toUByte()
                if (octet in 33u..126u) octet.toInt().toChar().toString()
                else "%" + octet.toString(16).uppercase().padStart(2, '0')
            }
        if (!DwebPath.isContainedPath(DwebPath.pathnameOf(tail))) return null
        return Address(host, if (tail == "/" || tail.isEmpty()) "" else "/" + tail.removePrefix("/"))
    }

    // Lowercase base32 CIDv1, raw or dag-pb, sha2-256 with exactly 32 digest bytes.
    // The first two bits after the prefix and the final two padding bits must be zero.
    private val cid = Regex("baf(?:krei|ybei)[a-h][a-z2-7]{50}[aeimquy4]")

    /** A supported content ID in that one spelling, so that the same ID never conflicts with itself. `Qm…` is the older one. */
    private fun contentId(id: String): String? {
        val multihash = if (id.length == 46 && id.startsWith("Qm")) VirtualOrigin.base58Decode(id) ?: return null else null
        val v1 = if (multihash == null) id else "b" + Base32.encodeLower(byteArrayOf(0x01, 0x70) + multihash)
        return v1.takeIf { cid.matches(it) && VirtualOrigin.normalizeCid(it) == it }
    }

    /** [aliased]: the records belong to another name, which a CNAME here points to. */
    data class Reply(val links: List<String>, val expiresMs: Long, val aliased: Boolean = false)
    data class Answer(val content: String, val expiresMs: Long)
    enum class Problem { UNAVAILABLE, REFUSED, INVALID, UNCONFIRMED, MISSING, UNSUPPORTED, CONFLICT, EXPIRED }
    class Failure(val problem: Problem) : Exception()

    /** Both owners must give conclusive replies. A failed query is never an empty RRset. */
    suspend fun resolve(
        name: String,
        clock: () -> Long,
        lookup: suspend (String) -> Reply,
    ): Answer {
        require(isHost(name))
        val prefix = lookup("_dnslink.$name")
        val apex = lookup(name)
        // DNSLink delegates with an alias at `_dnslink.` only. One at the name itself leads to the
        // records of whoever hosts an ordinary website there.
        val links = (prefix.links + if (apex.aliased) emptyList() else apex.links).filter { it.startsWith("dnslink=") }
        if (links.isEmpty()) throw Failure(Problem.MISSING)
        // A name can link to other networks too. The DNSLink spec has clients ignore those.
        val targets = links.filter { it.startsWith("dnslink=/ipfs/") }
            .map { contentId(it.removePrefix("dnslink=/ipfs/")) }.distinct()
        if (targets.size > 1) throw Failure(Problem.CONFLICT)
        val id = targets.singleOrNull() ?: throw Failure(Problem.UNSUPPORTED)
        val expiry = minOf(prefix.expiresMs, apex.expiresMs)
        if (clock() >= expiry) throw Failure(Problem.EXPIRED)
        return Answer(id, expiry)
    }

    /** RFC 8484 GET with a zero ID. Request AD, without requesting DNSSEC records. */
    fun query(owner: String): ByteArray {
        require(isHost(owner.removePrefix("_dnslink.")))
        val bytes = ByteArrayOutputStream()
        with(DataOutputStream(bytes)) {
            writeShort(0)
            writeShort(0x0120)
            writeShort(1)
            repeat(3) { writeShort(0) }
            owner.split('.').forEach {
                writeByte(it.length)
                writeBytes(it)
            }
            writeByte(0)
            writeShort(16) // TXT
            writeShort(1) // IN
        }
        return bytes.toByteArray()
    }

    /** AD reflects the chosen resolver's assertion. This client does not verify the name. */
    fun parse(owner: String, wire: ByteArray, startMs: Long, ageSeconds: Long): Reply {
        if (wire.size !in 12..MAX_BYTES || ageSeconds !in 0..Int.MAX_VALUE.toLong()) throw Failure(Problem.INVALID)
        val input = DataInputStream(wire.inputStream())
        fun word() = input.readUnsignedShort()
        fun checkWire(ok: Boolean) {
            if (!ok) throw Failure(Problem.INVALID)
        }
        fun bytes(n: Int): ByteArray {
            checkWire(n <= input.available())
            return ByteArray(n).also { input.readFully(it) }
        }
        try {
            checkWire(word() == 0)
            val flags = word()
            checkWire(flags and 0xfa50 == 0x8000 && word() == 1)
            val count = word()
            val authority = word()
            val additional = word()
            val question = query(owner).drop(12).toByteArray()
            checkWire(bytes(question.size).contentEquals(question))
            val status = flags and 15
            if (status == 5) throw Failure(Problem.REFUSED)
            if (status != 0 && status != 3) throw Failure(Problem.UNAVAILABLE)
            if (flags and 0x20 == 0) throw Failure(Problem.UNCONFIRMED)
            var lifetime = 300L
            fun limit(ttl: Int) {
                checkWire(ttl >= 0)
                val remaining = ttl.toLong() - ageSeconds
                if (remaining <= 0) throw Failure(Problem.EXPIRED)
                lifetime = minOf(lifetime, remaining)
            }
            // A name in lowercase wire form, without compression. Each pointer must lead further back.
            fun name(): String {
                val start = wire.size - input.available()
                var at = start
                var floor = start
                var end = 0
                val name = StringBuilder()
                fun octet(i: Int) = wire.getOrNull(i)?.toUByte()?.toInt() ?: throw Failure(Problem.INVALID)
                while (true) {
                    val length = octet(at)
                    if (length >= 192) {
                        val target = ((length and 63) shl 8) or octet(at + 1)
                        checkWire(target in 12 until floor)
                        if (end == 0) end = at + 2
                        at = target
                        floor = target
                        continue
                    }
                    checkWire(length < 64 && name.length + length < 255)
                    for (i in at..at + length) name.append(octet(i).toChar().let { if (it in 'A'..'Z') it + 32 else it })
                    at += length + 1
                    if (length == 0) break
                }
                bytes((if (end == 0) at else end) - start)
                return name.toString()
            }
            val aliases = mutableMapOf<String, String>()
            val texts = mutableListOf<Pair<String, String>>()
            repeat(count) {
                val at = name()
                val type = word()
                checkWire((type == 5 || type == 16) && word() == 1)
                // The shortest lifetime applies to the entire reply, including non-links.
                limit(input.readInt())
                val size = word()
                if (type == 5) {
                    val left = input.available()
                    checkWire(aliases.put(at, name()) == null && left - input.available() == size)
                    return@repeat
                }
                val data = DataInputStream(bytes(size).inputStream())
                checkWire(data.available() > 0)
                texts += at to buildString {
                    while (data.available() != 0) {
                        val part = ByteArray(data.readUnsignedByte())
                        data.readFully(part)
                        append(part.toString(Charsets.US_ASCII))
                    }
                }
            }
            // A recursive resolver sends the whole chain. Never ask again for an alias.
            val chain = mutableListOf(question.dropLast(4).toByteArray().toString(Charsets.ISO_8859_1))
            while (true) {
                val next = aliases.remove(chain.last()) ?: break
                checkWire(next !in chain)
                chain += next
                if (chain.size > 1 + MAX_ALIASES) throw Failure(Problem.UNSUPPORTED)
            }
            checkWire(aliases.isEmpty() && texts.all { it.first == chain.last() })
            checkWire(status == 0 || texts.isEmpty())
            val result = texts.map { it.second }.filter { it.startsWith("dnslink=") }
            // Only skip encoded names. Never dereference authority or additional data.
            fun DataInputStream.skipName() {
                while (true) {
                    val length = readUnsignedByte()
                    if (length == 0) return
                    if (length >= 192) {
                        readUnsignedByte()
                        return
                    }
                    checkWire(length <= 63 && skipBytes(length) == length)
                }
            }
            var denial = false
            repeat(authority + additional) { index ->
                input.skipName()
                val type = word()
                val klass = word()
                val ttl = input.readInt()
                if (type == 41) checkWire(ttl ushr 24 == 0)
                val data = bytes(word())
                if (texts.isEmpty() && index < authority && type == 6) {
                    // RFC 2308. The absence of a competing link can expire before the link.
                    checkWire(!denial && klass == 1)
                    denial = true
                    val soa = DataInputStream(data.inputStream())
                    soa.skipName()
                    soa.skipName()
                    checkWire(soa.available() == 20)
                    repeat(4) { soa.readInt() }
                    limit(minOf(ttl, soa.readInt()))
                }
            }
            checkWire(input.available() == 0)
            if (texts.isEmpty() && !denial) throw Failure(Problem.UNCONFIRMED)
            return Reply(result, startMs + lifetime * 1000L, aliased = chain.size > 1)
        } catch (_: java.io.EOFException) {
            throw Failure(Problem.INVALID)
        }
    }

    const val MAX_BYTES = 8192
    private const val MAX_ALIASES = 2
}
