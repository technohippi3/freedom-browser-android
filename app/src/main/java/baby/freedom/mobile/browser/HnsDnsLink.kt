package baby.freedom.mobile.browser

import baby.freedom.mobile.ens.Base32
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.math.BigInteger

/** Only a name explicitly entered by the user. Never treat a bare word as HNS. */
internal object HnsDnsLink {
    fun allowed(privateTab: Boolean, tor: Boolean, externalIpfs: Boolean) =
        !privateTab && !tor && !externalIpfs

    private const val LABEL = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    private val labels = Regex("$LABEL(?:\\.$LABEL)*")

    // With `_443._tcp.` in front, the name still has to fit into the 255 bytes of a DNS question.
    private const val MAX_HOST = 243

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

    // A base36 CIDv1 of a libp2p key: an Ed25519 key itself, or the SHA-256 of another one.
    private val publisher = Regex("k[1-9a-z][0-9a-z]{54,60}")
    private val inlineKey = byteArrayOf(1, 0x72, 0, 36, 8, 1, 18, 32)
    private val hashedKey = byteArrayOf(1, 0x72, 0x12, 32)

    /** An IPNS key in the spelling that is also its origin. `12D3Koo…` and `Qm…` are the older ones. */
    private fun publisherKey(id: String): String? {
        val bytes = when {
            publisher.matches(id) -> BigInteger(id.substring(1), 36).toByteArray()
            id.length in 46..52 && (id.startsWith("12D3Koo") || id.startsWith("Qm")) ->
                byteArrayOf(1, 0x72) + (VirtualOrigin.base58Decode(id) ?: return null)
            else -> return null
        }
        val known = listOf(inlineKey, hashedKey).any { bytes.size == it.size + 32 && bytes.copyOf(it.size).contentEquals(it) }
        return if (known) "k" + BigInteger(bytes).toString(36) else null
    }

    /** [aliased]: the records belong to another name, which a CNAME here points to. */
    data class Reply(val links: List<String>, val expiresMs: Long, val aliased: Boolean = false)

    /** The data of the records asked for, as they came. */
    class Records(val data: List<ByteArray>, val expiresMs: Long, val aliased: Boolean)

    const val A = 1
    const val TXT = 16
    const val AAAA = 28
    const val DNSKEY = 48
    const val TLSA = 52

    /** Where a name leads, until the records behind it run out. */
    sealed interface Destination {
        val expiresMs: Long
    }

    /** An IPFS content ID, or with [ipns] the key of whoever publishes there. An ordinary website is [HnsSites.Site]. */
    data class Answer(val content: String, override val expiresMs: Long, val ipns: Boolean = false) : Destination {
        val uri: String get() = (if (ipns) "ipns://" else "ipfs://") + content
    }

    /** [conclusive]: an authenticated answer about the name, so that no other resolver is asked. */
    enum class Problem(val conclusive: Boolean = false) {
        UNAVAILABLE, REFUSED, INVALID, UNCONFIRMED, MISSING(true), UNSUPPORTED(true), CONFLICT(true), WEBSITE(true), EXPIRED,
    }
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
        fun idsOn(network: String) = links.filter { it.startsWith("dnslink=/$network/") }.map { it.removePrefix("dnslink=/$network/") }
        val targets = (idsOn("ipfs").map { contentId(it) to false } + idsOn("ipns").map { publisherKey(it) to true }).distinct()
        if (targets.all { (id) -> id == null }) throw Failure(Problem.UNSUPPORTED)
        val target = targets.singleOrNull()
        val id = target?.first ?: throw Failure(Problem.CONFLICT)
        val expiry = minOf(prefix.expiresMs, apex.expiresMs)
        if (clock() >= expiry) throw Failure(Problem.EXPIRED)
        return Answer(id, expiry, ipns = target.second)
    }

    /** RFC 8484 GET with a zero ID. Request AD, without requesting DNSSEC records. */
    fun query(owner: String, type: Int = TXT): ByteArray {
        require(owner.isEmpty() || isHost(owner.removePrefix(if (type == TLSA) "_443._tcp." else "_dnslink.")))
        val bytes = ByteArrayOutputStream()
        with(DataOutputStream(bytes)) {
            writeShort(0)
            writeShort(0x0120)
            writeShort(1)
            repeat(3) { writeShort(0) }
            if (owner.isNotEmpty()) owner.split('.').forEach {
                writeByte(it.length)
                writeBytes(it)
            }
            writeByte(0)
            writeShort(type)
            writeShort(1) // IN
        }
        return bytes.toByteArray()
    }

    /** The DNSLink records of a TXT reply. */
    fun parse(owner: String, wire: ByteArray, startMs: Long, ageSeconds: Long): Reply {
        val records = parse(owner, TXT, wire, startMs, ageSeconds)
        return Reply(records.data.map(::text).filter { it.startsWith("dnslink=") }, records.expiresMs, records.aliased)
    }

    private fun text(record: ByteArray): String {
        if (record.isEmpty()) throw Failure(Problem.INVALID)
        return buildString {
            var at = 0
            while (at < record.size) {
                val end = at + 1 + record[at].toUByte().toInt()
                if (end > record.size) throw Failure(Problem.INVALID)
                append(record.copyOfRange(at + 1, end).toString(Charsets.US_ASCII))
                at = end
            }
        }
    }

    /** AD is the word of whoever was asked: a resolver, or the node on this device, which has checked the name. */
    fun parse(owner: String, wanted: Int, wire: ByteArray, startMs: Long, ageSeconds: Long): Records {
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
            val question = query(owner, wanted).drop(12).toByteArray()
            checkWire(bytes(question.size).contentEquals(question))
            val status = flags and 15
            if (status == 5) throw Failure(Problem.REFUSED)
            if (status != 0 && status != 3) throw Failure(Problem.UNAVAILABLE)
            if (flags and 0x20 == 0) throw Failure(Problem.UNCONFIRMED)
            var lifetime = 300L
            fun limit(ttl: Int) {
                checkWire(ttl >= 0)
                val remaining = ttl.toLong() - ageSeconds
                // 0 is a record's last second, not one that has run out.
                if (remaining < 0) throw Failure(Problem.EXPIRED)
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
            val records = mutableListOf<Pair<String, ByteArray>>()
            repeat(count) {
                val at = name()
                val type = word()
                checkWire((type == 5 || type == wanted) && word() == 1)
                // The shortest lifetime applies to the entire reply, including non-links.
                limit(input.readInt())
                val size = word()
                if (type == 5) {
                    val left = input.available()
                    checkWire(aliases.put(at, name()) == null && left - input.available() == size)
                    return@repeat
                }
                records += at to bytes(size)
            }
            // A recursive resolver sends the whole chain. Never ask again for an alias.
            val chain = mutableListOf(question.dropLast(4).toByteArray().toString(Charsets.ISO_8859_1))
            while (true) {
                val next = aliases.remove(chain.last()) ?: break
                checkWire(next !in chain)
                chain += next
                if (chain.size > 1 + MAX_ALIASES) throw Failure(Problem.UNSUPPORTED)
            }
            checkWire(aliases.isEmpty() && records.all { it.first == chain.last() })
            checkWire(status == 0 || records.isEmpty())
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
                if (records.isEmpty() && index < authority && type == 6) {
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
            if (records.isEmpty() && !denial) throw Failure(Problem.UNCONFIRMED)
            return Records(records.map { it.second }, startMs + lifetime * 1000L, aliased = chain.size > 1)
        } catch (_: java.io.EOFException) {
            throw Failure(Problem.INVALID)
        }
    }

    const val MAX_BYTES = 8192
    private const val MAX_ALIASES = 2
}
