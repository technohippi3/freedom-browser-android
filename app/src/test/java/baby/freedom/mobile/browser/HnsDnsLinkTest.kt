package baby.freedom.mobile.browser

import baby.freedom.mobile.browser.HnsDnsLink.Address
import baby.freedom.mobile.browser.HnsDnsLink.Answer
import baby.freedom.mobile.browser.HnsDnsLink.Failure
import baby.freedom.mobile.browser.HnsDnsLink.Problem
import baby.freedom.mobile.browser.HnsDnsLink.Reply
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.util.Base64
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.Buffer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HnsDnsLinkTest {
    private val raw = "bafkreiafamzsp5bapvbpmqgich7rdidmw4k7qj2p7247e54re6egincuuy"
    private val dag = "bafybeifld3uybj6azujisdnxu6cm7mombldpbt3au4g33nwnqx7dsgjrta"
    private val announcement = "dnslink=/ipfs/$raw"
    private val root = "sample"
    private val owner = "_dnslink.$root"
    private val first = Answer(announcement, 5000L)

    @Test fun localPolicy() {
        assertTrue(HnsDnsLink.allowed(false, false, false))
        assertFalse(HnsDnsLink.allowed(true, false, false))
        assertFalse(HnsDnsLink.allowed(false, true, false))
        assertFalse(HnsDnsLink.allowed(false, false, true))
    }

    @Test fun explicitNamesOnly() {
        assertEquals(Address(root), HnsDnsLink.address(" HNS://Sample/ "))
        assertEquals(Address("a"), HnsDnsLink.address("hns://a"))
        assertEquals(Address("a.b-c.sample"), HnsDnsLink.address("hns://A.b-c.Sample"))
        assertEquals(Address("2026"), HnsDnsLink.address("hns://2026"))
        assertFalse(HnsDnsLink.claims("sample"))
        assertFalse(HnsDnsLink.claims("https://example.org/hns://sample"))
        assertFalse(HnsDnsLink.claims("hns: what is handshake"))
        for (typed in listOf("hns:", " HNS:sample", "hns: ", "hns: //sample")) assertTrue(HnsDnsLink.claims(typed))
        for (bad in listOf("", "/path", "a:b", "a:443/", "a%2eb", "u@a", "a\\b", "a\nb", "a b", "a\u0000b", "é", "a.é",
            "\u212A", "-a", "a-", "a.", ".a", "a..b", "a.-b", "a_b", "a".repeat(64), "192.0.2.1", "1.2/x", "[::1]",
            "localhost", "Onion", "example", "eth/", "ipfs", "router.lan", "name.eth", "site.onion")) {
            assertTrue(bad, HnsDnsLink.claims("hns://$bad"))
            assertNull(bad, HnsDnsLink.address("hns://$bad"))
        }
    }

    @Test fun ordinaryDomainsAreNeverLookedUp() {
        for (bad in listOf("com", "site.com", "a.co.uk", "shop.club/x", "a.za", "www.ck", "xn--p1ai", "a.xn--p1ai", "github.io")) {
            assertNull(bad, HnsDnsLink.address("hns://$bad"))
        }
        // An ordinary ending further left says nothing about the name.
        assertEquals(Address("com.sample"), HnsDnsLink.address("hns://com.sample"))
    }

    @Test fun theNameMustFitTheQuestion() {
        val longest = List(4) { "a".repeat(60) }.joinToString(".")
        assertEquals(243, longest.length)
        assertEquals(longest, HnsDnsLink.address("hns://$longest")?.host)
        // Header, then `_443._tcp.` and the name in 255 bytes, type and class.
        assertEquals(12 + 255 + 4, HnsDnsLink.query("_443._tcp.$longest", HnsDnsLink.TLSA).size)
        assertNull(HnsDnsLink.address("hns://b$longest"))
    }

    @Test fun pathsQueriesAndFragmentsAreCarriedOver() {
        fun tail(typed: String) = HnsDnsLink.address("hns://a.sample$typed")?.tail
        for (kept in listOf("/docs", "/docs/?page=2#top", "/a%2Fb", "/a%252e%252e/b", "//x", "/x?../y", "/#/../route")) {
            assertEquals(kept, tail(kept))
        }
        assertEquals("", tail(""))
        assertEquals("", tail("/"))
        assertEquals("/?page=2", tail("?page=2"))
        assertEquals("/#top", tail("#top"))
        assertEquals("/%C3%BCber%20uns/%F0%9F%A6%8A?q=%E2%80%AE", tail("/über uns/\uD83E\uDD8A?q=\u202E"))
        for (bad in listOf("/..", "/../x", "/a/./b", "/%2e%2E/x", "/a%2f..%5cb", "/a\\b")) assertNull(bad, tail(bad))
        assertEquals(
            "ipfs://$raw/docs?page=2",
            VirtualOrigin.displayUrlFor(VirtualOrigin.toVirtualUrl("ipfs://$raw" + tail("/docs?page=2"))!!),
        )
    }

    @Test fun resolverIsExplicitHttpsOnly() {
        assertNotNull(HnsResolver.endpoint("https://resolver.example/dns-query"))
        for (bad in listOf("", "http://resolver.example/dns-query", "https://a@resolver.example/dns-query",
            "https://resolver.example", "https://service.onion./q", "https://example.org/q?a",
            "https://example.org/q#b", "https://a\\b.example/q", "https://example.org/\nq",
            "https://192.168.1.2/q", "https://10.0.0.1.nip.io/q", "https://router.local/q",
            "https://router/q", "https://[fd00::1]/q")) {
            assertNull(HnsResolver.endpoint(bad))
        }
    }

    private fun failAs(expected: Problem, block: () -> Unit) {
        try {
            block()
            error("Expected $expected")
        } catch (failure: Failure) {
            assertEquals(expected, failure.problem)
        }
    }

    private fun resolve(sub: List<Answer>, apex: List<Answer> = emptyList(), now: Long = 1) = runBlocking {
        HnsDnsLink.resolve(root, { now }) {
            val records = if (it == owner) sub else apex
            Reply(records.map { entry -> entry.content }, records.minOfOrNull { entry -> entry.expiresMs } ?: Long.MAX_VALUE)
        }
    }

    @Test fun eitherLocationCanPublish() {
        val records = listOf(first, Answer("unrelated", 10))
        assertEquals(raw, resolve(records).content)
        assertEquals(raw, resolve(emptyList(), records).content)
        assertEquals(dag, resolve(listOf(Answer("dnslink=/ipfs/$dag", 10))).content)
        assertEquals("ipfs://$raw", VirtualOrigin.displayUrlFor(VirtualOrigin.toVirtualUrl("ipfs://$raw")!!)?.trimEnd('/'))
    }

    @Test fun shortestLifetimeWinsAndFreshnessIsRequired() {
        assertEquals(21L, resolve(listOf(first), listOf(first.copy(expiresMs = 21))).expiresMs)
        failAs(Problem.EXPIRED) { resolve(listOf(first), now = 5000) }
    }

    @Test fun recordsMustAgree() {
        val other = Answer("dnslink=/ipfs/$dag", 5000)
        failAs(Problem.CONFLICT) { resolve(listOf(first, other)) }
        failAs(Problem.CONFLICT) { resolve(listOf(first), listOf(other)) }
        failAs(Problem.MISSING) { resolve(emptyList(), listOf(Answer("other", 1))) }
    }

    @Test fun linksToOtherNetworksAreIgnored() {
        val swarm = Answer("dnslink=/bzz/" + "a".repeat(64), 5000)
        assertEquals(raw, resolve(listOf(swarm, first)).content)
        assertEquals(raw, resolve(listOf(swarm), listOf(first)).content)
        failAs(Problem.UNSUPPORTED) { resolve(listOf(swarm)) }
    }

    @Test fun noDowngradeFromAnOutage() {
        val seen = mutableListOf<String>()
        failAs(Problem.UNAVAILABLE) {
            runBlocking {
                HnsDnsLink.resolve(root, { 10 }) {
                    seen += it
                    if (it == root) throw Failure(Problem.UNAVAILABLE)
                    Reply(listOf(first.content), first.expiresMs)
                }
            }
        }
        assertEquals(listOf(owner, root), seen)
    }

    // Preserve both recursive replies. Parsing the positive apex independently shows
    // that its contents cannot override a failed or unauthenticated first question.
    private fun stopsAtPrefix(label: String, reason: Problem, prefix: String, apex: String) {
        val seen = mutableListOf<String>()
        val positive = HnsDnsLink.parse(label, Base64.getDecoder().decode(apex), 0, 0).links.single()
        assertEquals(announcement, positive)
        failAs(reason) {
            runBlocking {
                HnsDnsLink.resolve(label, { 1L }) { name ->
                    seen += name
                    val reply = if (name == label) apex else prefix
                    HnsDnsLink.parse(name, Base64.getDecoder().decode(reply), 0, 0)
                }
            }
        }
        assertEquals(listOf("_dnslink.$label"), seen)
    }

    // Handshake mainnet at height 361945. The first question returned SERVFAIL.
    @Test fun prefixFailureStopsBeforeAPositiveApex() {
        stopsAtPrefix(
            "prosite", Problem.UNAVAILABLE,
            prefix = "AACBggABAAAAAAAACF9kbnNsaW5rB3Byb3NpdGUAABAAAQ==",
            apex = "AACBoAABAAEAAAAAB3Byb3NpdGUAABAAAcAMABAAAQAAVGAASklkbnNsaW5rPS9pcGZzL2JhZmtyZWlh" +
                "ZmFtenNwNWJhcHZicG1xZ2ljaDdyZGlkbXc0azdxajJwNzI0N2U1NHJlNmVnaW5jdXV5",
        )
    }

    // Private hnsd regtest. A TXT-only name returned an empty NOERROR without AD.
    @Test fun unconfirmedEmptyPrefixStopsBeforeAPositiveApex() {
        stopsAtPrefix(
            "hstxtonly", Problem.UNCONFIRMED,
            prefix = "AACBgAABAAAAAQAACF9kbnNsaW5rCWhzdHh0b25seQAAEAABAAAGAAEAAA4QABYAAHjELdsAAAcIAAAD" +
                "hAAJOoAAAVGA",
            apex = "AACBoAABAAEAAAAACWhzdHh0b25seQAAEAABwAwAEAABAABUYABKSWRuc2xpbms9L2lwZnMvYmFma3Jl" +
                "aWFmYW16c3A1YmFwdmJwbXFnaWNoN3JkaWRtdzRrN3FqMnA3MjQ3ZTU0cmU2ZWdpbmN1dXk=",
        )
    }

    @Test fun strictContentId() {
        for (bad in listOf("dnslink=/ipns/$raw", "dnslink=/ipfs/$raw/path", "$announcement.",
            announcement.dropLast(1) + "z", "dnslink=/ipfs/bafkreiz" + raw.drop(8), "dnslink=$raw",
            "dnslink=//site", "dnslink=/ipfs/" + raw.uppercase(), "dnslink=/ipfs/", "dnslink=/ipfs/é",
            "dnslink=/ipfs/ $raw")) {
            failAs(Problem.UNSUPPORTED) { resolve(listOf(Answer(bad, 10))) }
        }
    }

    @Test fun theOlderSpellingIsTheSameContentId() {
        val older = Answer("dnslink=/ipfs/QmYoQ3LNQWVAALd4H5tyZf79nNQsCo7xbJEiCiqhMTGfrr", 5000)
        val id = "bafybeie3n33sjqumuhn2l3vecje2f4batrn3x6qtvdtj7wdh7x4xfk6adm"
        assertEquals(id, resolve(listOf(older)).content)
        assertEquals(id, resolve(listOf(older), listOf(Answer("dnslink=/ipfs/$id", 5000))).content)
        failAs(Problem.CONFLICT) { resolve(listOf(older), listOf(first)) }
        // Another digest length, another hash, and a letter that base58 leaves out.
        for (bad in listOf("Qmr2iQqAA7HCu7C94W89jxJNatfMr7sAfPimA3hcnDnd78", "PTW2KAGRxwF5Pcbwp9k47maeSrSSU4QgX6Rg1UVt2y4prE",
            "QmYoQ3LNQWVAALd4H5tyZf79nNQsCo7xbJEiCiqhMTGf0r")) {
            failAs(Problem.UNSUPPORTED) { resolve(listOf(Answer("dnslink=/ipfs/$bad", 5000))) }
        }
    }

    private fun reply(flags: Int = 0x81a0, present: Boolean = true, type: Int = 16, ptr: Int = 0xc00c): ByteArray {
        val out = ByteArrayOutputStream()
        with(DataOutputStream(out)) {
            writeShort(0)
            writeShort(flags)
            writeShort(1)
            writeShort(if (present) 1 else 0)
            writeInt(0)
            write(HnsDnsLink.query(owner).drop(12).toByteArray())
            if (present) {
                writeShort(ptr)
                writeShort(type)
                writeShort(1)
                writeInt(90)
                writeShort(announcement.length + 2)
                writeByte(8)
                writeBytes(announcement.take(8))
                writeByte(announcement.length - 8)
                writeBytes(announcement.drop(8))
            }
        }
        return out.toByteArray()
    }

    @Test fun exactQuestionAndSplitTxt() {
        val answer = HnsDnsLink.parse(owner, reply(), 1000, 1)
        assertEquals(announcement, answer.links.single())
        assertEquals(90000L, answer.expiresMs)
        failAs(Problem.UNCONFIRMED) { HnsDnsLink.parse(owner, reply(flags = 0x81a3, present = false), 0, 0) }
        assertEquals(0L, HnsDnsLink.parse(owner, reply(), 0, 90).expiresMs)
        failAs(Problem.EXPIRED) { HnsDnsLink.parse(owner, reply(), 0, 91) }
    }

    @Test fun bareDenialBoundsThePendingLink() {
        // Unmodified recursive NODATA at hnsdemo. Both SOA lifetime fields are 60.
        val wire = Base64.getDecoder().decode(
            "AACBoAABAAAAAQAAB2huc2RlbW8AABAAAcAMAAYAAQAAADwAIAJuc8AMBG1haWzADAAAAAEAAAB4AAAAPAAADhAAAAA8",
        )
        fun parse(bytes: ByteArray, age: Long = 0) = HnsDnsLink.parse("hnsdemo", bytes, 1000, age)
        val negative = parse(wire, 10)
        assertTrue(negative.links.isEmpty())
        assertEquals(51_000L, negative.expiresMs)
        val link = Reply(listOf(announcement), 91_000L)
        fun visit(now: Long) = runBlocking {
            HnsDnsLink.resolve("hnsdemo", { now }) { if (it == "hnsdemo") negative else link }
        }
        assertEquals(51_000L, visit(50_999).expiresMs)
        failAs(Problem.EXPIRED) { visit(51_000) }
        failAs(Problem.EXPIRED) { parse(wire, 61) }
        val ttlLastByte = HnsDnsLink.query("hnsdemo").size + 9
        for (offset in listOf(ttlLastByte, wire.lastIndex)) {
            assertEquals(8_000L, parse(wire.copyOf().apply { this[offset] = 7 }).expiresMs)
        }
        val additionalOnly = wire.copyOf().apply {
            this[9] = 0
            this[11] = 1
        }
        failAs(Problem.UNCONFIRMED) { parse(additionalOnly) }
        failAs(Problem.INVALID) { parse(wire.copyOf(wire.size - 1)) }
    }

    @Test fun partialCompressionMustIdentifyTheSameSuffix() {
        val start = HnsDnsLink.query(owner).size
        val wire = reply()
        val label = byteArrayOf(8) + "_dnslink".toByteArray()
        val suffix = 12 + label.size
        fun packet(target: Int) = wire.copyOf(start) + label +
            byteArrayOf(0xc0.toByte(), target.toByte()) + wire.copyOfRange(start + 2, wire.size)
        val partial = packet(suffix)
        assertEquals(announcement, HnsDnsLink.parse(owner, partial, 0, 0).links.single())
        val second = packet(start + label.size)
        val two = partial + second.copyOfRange(start, second.size)
        two[7] = 2
        assertEquals(2, HnsDnsLink.parse(owner, two, 0, 0).links.size)
        for (target in listOf(12, suffix + 1, start, start + label.size, start + label.size + 2)) {
            failAs(Problem.INVALID) { HnsDnsLink.parse(owner, packet(target), 0, 0) }
        }
        partial[start + 1] = 'x'.code.toByte()
        failAs(Problem.INVALID) { HnsDnsLink.parse(owner, partial, 0, 0) }
    }

    @Test fun rejectsMalformedOrInconclusiveReplies() {
        val wire = reply()
        for (bad in listOf(reply(type = 1), reply(ptr = 0xc010), reply(flags = 0x83a0), wire + 0.toByte(),
            reply(flags = 0x81a3), wire.copyOf().apply { this[0] = 1 }, ByteArray(8193))) {
            failAs(Problem.INVALID) { HnsDnsLink.parse(owner, bad, 0, 0) }
        }
        for (n in wire.indices) failAs(Problem.INVALID) { HnsDnsLink.parse(owner, wire.copyOf(n), 0, 0) }
        failAs(Problem.INVALID) { HnsDnsLink.parse(root, wire, 0, 0) }
        failAs(Problem.UNCONFIRMED) { HnsDnsLink.parse(owner, reply(flags = 0x8180), 0, 0) }
        failAs(Problem.UNAVAILABLE) { HnsDnsLink.parse(owner, reply(flags = 0x8182), 0, 0) }
        failAs(Problem.REFUSED) { HnsDnsLink.parse(owner, reply(flags = 0x8185), 0, 0) }
    }

    private fun wire(name: String) = ByteArrayOutputStream().apply {
        name.split('.').forEach {
            write(it.length)
            write(it.toByteArray(Charsets.ISO_8859_1))
        }
        write(0)
    }.toByteArray()

    private class Record(val owner: ByteArray, val type: Int, val ttl: Int, val data: ByteArray)

    private fun alias(from: String, to: String, ttl: Int = 90) = Record(wire(from), 5, ttl, wire(to))
    private fun text(at: String, value: String = announcement, ttl: Int = 90) =
        Record(wire(at), 16, ttl, byteArrayOf(value.length.toByte()) + value.toByteArray())
    private fun soa(at: String, ttl: Int = 90) = Record(wire(at), 6, ttl, wire("ns") + wire("mail") + ByteArray(16) + byteArrayOf(0, 0, 0, ttl.toByte()))

    private fun message(answers: List<Record>, authority: List<Record> = emptyList(), status: Int = 0): ByteArray {
        val out = ByteArrayOutputStream()
        with(DataOutputStream(out)) {
            writeShort(0)
            writeShort(0x81a0 or status)
            for (n in listOf(1, answers.size, authority.size, 0)) writeShort(n)
            write(HnsDnsLink.query(owner).drop(12).toByteArray())
            for (record in answers + authority) {
                write(record.owner)
                writeShort(record.type)
                writeShort(1)
                writeInt(record.ttl)
                writeShort(record.data.size)
                write(record.data)
            }
        }
        return out.toByteArray()
    }

    private fun read(answers: List<Record>, authority: List<Record> = emptyList(), status: Int = 0) =
        HnsDnsLink.parse(owner, message(answers, authority, status), 0, 0)

    @Test fun anAliasIsFollowedInsideOneReply() {
        val one = read(listOf(alias(owner, "_dnslink.host.example"), text("_dnslink.host.example")))
        assertEquals(Reply(listOf(announcement), 90_000, aliased = true), one)
        // In any order, and DNS compares names without case.
        val two = listOf(text("c.example", ttl = 80), alias("B.Example", "c.EXAMPLE", ttl = 20), alias(owner.uppercase(), "b.example"))
        for (records in listOf(two, two.reversed())) assertEquals(Reply(listOf(announcement), 20_000, aliased = true), read(records))
        failAs(Problem.UNSUPPORTED) {
            read(listOf(alias(owner, "b"), alias("b", "c"), alias("c", "d"), text("d")))
        }
    }

    private val key = "k51qzi5uqu5dg7hrs1jyr49oygapxsw71v7pv43rk8lemejo9h2m3hkzvww8io"
    // The RSA key of the IPFS gateway conformance fixtures.
    private val hashed = "k2k4r8m7xvggw5pxxk3abrkwyer625hg01hfyggrai7lk1m63fuihi7w"
    private fun ipns(id: String) = Answer("dnslink=/ipns/$id", 5000)

    @Test fun anIpnsKeyIsItsOwnOrigin() {
        val spellings = mapOf(
            key to "12D3KooW9tJMax94Lrqw7Y5Qw36viGQAS2gTEPQ5Wg1vTk7xPfQs",
            hashed to "QmVujd5Vb7moysJj8itnGufN7MEtPRCNHkKpNuA4onsRa3",
        )
        for ((id, older) in spellings) {
            val answer = resolve(listOf(ipns(id)), listOf(ipns(older)))
            assertEquals(Answer(id, 5000, ipns = true), answer)
            assertEquals("ipns://$id", answer.uri)
            val url = requireNotNull(VirtualOrigin.toVirtualUrl(answer.uri))
            assertEquals(ContentRoot.IpnsKey(id), VirtualOrigin.parseHostOfUrl(url))
            assertEquals(answer.uri, VirtualOrigin.displayUrlFor(url)?.trimEnd('/'))
            assertEquals(answer, resolve(listOf(ipns(older))))
        }
        assertEquals("ipfs://$raw", resolve(listOf(first)).uri)
    }

    @Test fun aKeyAndContentOrTwoKeysConflict() {
        failAs(Problem.CONFLICT) { resolve(listOf(ipns(key)), listOf(first)) }
        failAs(Problem.CONFLICT) { resolve(listOf(ipns(key), ipns(hashed))) }
        // An unusable link leaves open which of the two was meant. Two of them leave nothing.
        failAs(Problem.CONFLICT) { resolve(listOf(ipns("site.example"), first)) }
        failAs(Problem.UNSUPPORTED) { resolve(listOf(ipns("site.example"), Answer("dnslink=/ipfs/none", 5000))) }
        failAs(Problem.EXPIRED) { resolve(listOf(ipns(key)), now = 5000) }
    }

    @Test fun otherNamesPathsAndUnknownKeysAreRefused() {
        for (id in listOf(
            "site.example", "site", "", "$key/", "$key/path", "$key?x", "$key#x", "$key.", " $key",
            key.uppercase(), "k0" + hashed.drop(1), "k" + "1".repeat(61), "k" + "a".repeat(63),
            "k2jmtxw8rjh1z69c6not3wtdxb0u3urbzhyll1t9jg6ox26dhi5sfi1m", // the content ID of a dag-pb block
            key.dropLast(1), hashed.dropLast(1), "k61" + key.drop(3), "k2k5" + hashed.drop(4),
            "12D3Koo", "12D3KooW9tJMax94Lrqw7Y5Qw36viGQAS2gTEPQ5Wg1vTk7xPfQ", "12D3Koo" + "1".repeat(45), "Qm" + "1".repeat(44),
        )) {
            failAs(Problem.UNSUPPORTED) { resolve(listOf(ipns(id))) }
        }
    }

    @Test fun anAliasCanBePointedToFromTheAnswer() {
        // `_dnslink.sample CNAME b.<.sample>`, and the TXT record's owner points into that alias.
        val question = HnsDnsLink.query(owner).size
        val target = byteArrayOf(1, 'b'.code.toByte(), 0xc0.toByte(), (12 + 9).toByte())
        val start = byteArrayOf(0xc0.toByte(), 12)
        val records = listOf(Record(start, 5, 90, target), Record(byteArrayOf(0xc0.toByte(), (question + 12).toByte()), 16, 90, text(owner).data))
        assertEquals(listOf(announcement), read(records).links)
        // Forward, onto itself, and one byte short or long.
        for (bad in listOf(
            listOf(Record(start, 5, 90, byteArrayOf(0xc0.toByte(), (question + 20).toByte()))),
            listOf(Record(start, 5, 90, byteArrayOf(0xc0.toByte(), (question + 12).toByte()))),
            listOf(Record(start, 5, 90, target + 0)),
            listOf(Record(start, 5, 90, target.copyOf(3))),
        )) failAs(Problem.INVALID) { read(bad, listOf(soa("sample"))) }
    }

    @Test fun anAliasThatLeadsNowhereIsNoLink() {
        val away = alias(owner, "b.example")
        val none = Reply(emptyList(), 30_000, aliased = true)
        assertEquals(none, read(listOf(away), listOf(soa("example", ttl = 30))))
        assertEquals(none, read(listOf(away), listOf(soa("example", ttl = 30)), status = 3))
        failAs(Problem.UNCONFIRMED) { read(listOf(away)) }
        for (bad in listOf(
            listOf(away, text("b.example"), text("other.example")),
            listOf(away, text(owner)),
            listOf(away, alias(owner, "c.example"), text("b.example")),
            listOf(away, alias("unrelated", "b.example"), text("b.example")),
            listOf(text("b.example")),
            listOf(alias(owner, owner)),
            listOf(away, alias("b.example", owner)),
            listOf(away, alias("b.example", "b.example")),
        )) failAs(Problem.INVALID) { read(bad, listOf(soa("example"))) }
        failAs(Problem.INVALID) { read(listOf(away, text("b.example")), status = 3) }
    }

    @Test fun anAliasOfTheNameItselfIsNoDnsLink() {
        fun visit(prefix: Reply, apex: Reply) = runBlocking {
            HnsDnsLink.resolve(root, { 1 }) { if (it == owner) prefix else apex }
        }
        val own = Reply(listOf(announcement), 5000, aliased = true)
        val hosting = Reply(listOf("dnslink=/ipfs/$dag"), 5000, aliased = true)
        assertEquals(raw, visit(own, hosting).content)
        failAs(Problem.MISSING) { visit(Reply(emptyList(), 5000), hosting) }
    }

    @Test fun checkedPointersAndLifetimeCap() {
        val ownerOffset = HnsDnsLink.query(owner).size
        val second = reply(ptr = 0xc000 or ownerOffset).drop(ownerOffset).toByteArray()
        val both = (reply() + second).apply { this[7] = 2 }
        assertEquals(2, HnsDnsLink.parse(owner, both, 0, 0).links.size)
        val large = reply().apply { this[ownerOffset + 6] = 1 }
        assertEquals(300000L, HnsDnsLink.parse(owner, large, 0, 0).expiresMs)
        failAs(Problem.INVALID) { HnsDnsLink.parse(owner, reply().apply { this[ownerOffset + 6] = -1 }, 0, 0) }
    }

    @Test fun httpResponsePolicy() {
        MockWebServer().use { server ->
            server.start()
            val client = OkHttpClient.Builder().followRedirects(false).build()
            fun ask(response: MockResponse): Reply {
                server.enqueue(response)
                val call = client.newCall(Request.Builder().url(server.url("/dns-query")).build())
                return runBlocking { HnsResolver.request(call) { wire, age -> HnsDnsLink.parse(owner, wire, 0, age) } }
            }
            fun ok() = MockResponse().setHeader("Content-Type", "application/dns-message")
                .setBody(Buffer().write(reply()))
            assertEquals(announcement, ask(ok()).links.single())
            failAs(Problem.REFUSED) { ask(ok().setResponseCode(403)) }
            failAs(Problem.UNAVAILABLE) { ask(ok().setResponseCode(502)) }
            failAs(Problem.UNAVAILABLE) { ask(ok().setResponseCode(302).setHeader("Location", server.url("/other"))) }
            failAs(Problem.INVALID) { ask(ok().setHeader("Content-Type", "text/html")) }
            failAs(Problem.INVALID) { ask(ok().setHeader("Age", "-1")) }
            failAs(Problem.INVALID) { ask(ok().setBody("x".repeat(8193))) }
            assertEquals(7, server.requestCount)
        }
    }
}
