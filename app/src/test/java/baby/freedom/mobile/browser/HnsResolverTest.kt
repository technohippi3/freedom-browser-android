package baby.freedom.mobile.browser

import baby.freedom.mobile.browser.HnsDnsLink.Problem
import java.net.InetAddress
import kotlinx.coroutines.runBlocking
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HnsResolverTest {
    private val cid = "bafkreiafamzsp5bapvbpmqgich7rdidmw4k7qj2p7247e54re6egincuuy"
    private val client = OkHttpClient.Builder().followRedirects(false).retryOnConnectionFailure(false).build()

    private fun reply(owner: String, text: String?, flags: Int = 0x81a0, ttl: Int = 60) =
        hnsReply(owner, HnsDnsLink.TXT, listOfNotNull(text?.let { byteArrayOf(it.length.toByte()) + it.toByteArray() }), flags, ttl)

    private fun message(wire: ByteArray) =
        MockResponse().setHeader("Content-Type", "application/dns-message").setBody(Buffer().write(wire))

    private fun link(content: String = "/ipfs/$cid") = reply("_dnslink.sample", "dnslink=$content")
    private fun nothing(owner: String = "sample", ttl: Int = 60) = reply(owner, null, ttl = ttl)

    private fun MockWebServer.asks(host: String): HttpUrl = url("/dns-query").newBuilder().host(host).build()

    /** What [first] and [second] were asked, and the answer or why there is none. */
    private fun visit(first: List<MockResponse>, second: List<MockResponse>, check: (Result<HnsResolver.Attested>, Int, Int) -> Unit) {
        MockWebServer().use { a ->
            MockWebServer().use { b ->
                first.forEach(a::enqueue)
                second.forEach(b::enqueue)
                a.start()
                b.start()
                val result = runCatching {
                    runBlocking {
                        HnsResolver.resolve("sample", listOf(a.asks("localhost"), b.asks("127.0.0.1")), { 0 }, client)
                    }
                }
                check(result, a.requestCount, b.requestCount)
            }
        }
    }

    private fun reasons(result: Result<*>) = (result.exceptionOrNull() as HnsResolver.Unanswered).reasons

    @Test fun theFirstServerThatAnswersIsTheOnlyOneAsked() =
        visit(listOf(link(), nothing()), emptyList()) { result, first, second ->
            assertEquals(HnsResolver.Attested(HnsDnsLink.Answer(cid, 60_000), "localhost"), result.getOrThrow())
            assertEquals(2 to 0, first to second)
        }

    @Test fun aServerWithoutAnAnswerIsFollowedByTheNext() {
        fun ok() = link()
        val noAnswer = listOf(
            listOf(MockResponse().setResponseCode(502)),
            listOf(MockResponse().setResponseCode(403)),
            listOf(MockResponse().setResponseCode(429)),
            listOf(MockResponse().setResponseCode(302).setHeader("Location", "https://other.example/")),
            listOf(MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AT_START)),
            listOf(ok().setHeader("Content-Type", "text/html")),
            // Not authenticated, a server failure, and a name it refuses.
            listOf(reply("_dnslink.sample", "dnslink=/ipfs/$cid", flags = 0x8180)),
            listOf(reply("_dnslink.sample", null, flags = 0x8182)),
            listOf(reply("_dnslink.sample", null, flags = 0x8185)),
            // The next server gets both questions, also when this one answered the first.
            listOf(ok(), MockResponse().setResponseCode(502)),
        )
        for (first in noAnswer) visit(first, listOf(ok(), nothing())) { result, a, b ->
            assertEquals("127.0.0.1", result.getOrThrow().host)
            assertEquals(HnsDnsLink.Answer(cid, 60_000), result.getOrThrow().answer)
            assertEquals(first.size to 2, a to b)
        }
    }

    @Test fun anAuthenticatedNoIsAnAnswer() {
        val answers = mapOf(
            Problem.MISSING to listOf(nothing("_dnslink.sample"), nothing(), tlsa()),
            Problem.WEBSITE to listOf(nothing("_dnslink.sample"), nothing(), tlsa(key), at(), at6()),
            Problem.UNSUPPORTED to listOf(link("/ipns/$cid"), nothing()),
            Problem.CONFLICT to listOf(link(), reply("sample", "dnslink=/ipfs/bafkreifhanafjxreb27yihhuexfntbbst2xdkva3yc6ai37pmfqaypreb4")),
        )
        for ((problem, first) in answers) visit(first, listOf(link(), nothing())) { result, _, second ->
            assertEquals(listOf("localhost" to problem), reasons(result))
            assertEquals(0, second)
        }
    }

    private val key = ByteArray(32) { it.toByte() }
    private fun tlsa(vararg keys: ByteArray, ttl: Int = 60) =
        hnsReply("_443._tcp.sample", HnsDnsLink.TLSA, keys.map { byteArrayOf(3, 1, 1) + it }, ttl = ttl)
    private fun at(vararg addresses: String, ttl: Int = 60) =
        hnsReply("sample", HnsDnsLink.A, addresses.map { InetAddress.getByName(it).address }, ttl = ttl)
    private fun at6(vararg addresses: String, ttl: Int = 60) =
        hnsReply("sample", HnsDnsLink.AAAA, addresses.map { InetAddress.getByName(it).address }, ttl = ttl)
    private val noLink get() = listOf(nothing("_dnslink.sample"), nothing())

    private fun website(vararg replies: MockResponse, check: (Result<HnsResolver.Attested>, Int) -> Unit) =
        visit(noLink + replies, listOf(link(), nothing())) { result, first, second ->
            assertEquals(0, second)
            check(result, first)
        }

    @Test fun aNameWithoutALinkCanHaveAWebsite() {
        val second = ByteArray(32) { 7 }
        website(tlsa(key, second), at("10.0.0.1", "8.8.4.4", "8.8.8.8"), at6("fd00::1", "2001:4860:4860::8888")) { result, asked ->
            val site = result.getOrThrow().answer as HnsSites.Site
            assertEquals("sample", site.host)
            assertEquals("localhost", site.resolver?.host)
            assertEquals(setOf(key.toByteString(), second.toByteString()), site.keys)
            // Only public addresses, in the order they came.
            assertEquals(listOf("8.8.4.4", "8.8.8.8", "2001:4860:4860:0:0:0:0:8888"), site.addresses.map { it.hostAddress })
            assertEquals(5, asked)
        }
        for (v4 in listOf(at(), at("192.168.1.1"))) website(tlsa(key), v4, at6("2001:4860:4860::8888")) { result, _ ->
            assertEquals(1, (result.getOrThrow().answer as HnsSites.Site).addresses.size)
        }
        website(tlsa(key), at("8.8.8.8"), at6()) { result, _ ->
            assertEquals(1, (result.getOrThrow().answer as HnsSites.Site).addresses.size)
        }
    }

    @After fun reset() = HnsNode.resetForTest()

    private fun onThisDevice(name: String): Result<HnsResolver.Attested> = runCatching {
        HnsNode.ask = ::recordedHnsdReply
        runBlocking { HnsResolver.resolve(name, listOf(null), { 0 }, Call.Factory { error("no server is asked") }) }
    }

    @Test fun theNodeOnThisDeviceAnswersInPlaceOfAServer() {
        val page = HnsDnsLink.Answer("bafybeie3n33sjqumuhn2l3vecje2f4batrn3x6qtvdtj7wdh7x4xfk6adm", 300_000)
        assertEquals(HnsResolver.Attested(page, null), onThisDevice("s48").getOrThrow())
        val site = onThisDevice("firewallet").getOrThrow().answer as HnsSites.Site
        assertNull(site.resolver)
        assertEquals(listOf("103.152.197.115"), site.addresses.map { it.hostAddress })
        assertEquals("3225e1df2299404a661762d9980a11fc922adcdd71813378d828ae774bf16cd5", site.keys.single().hex())
        // No such name, one without signatures, and one whose servers don't answer.
        val none = mapOf("nosuchname7f3a9" to Problem.MISSING, "humbly" to Problem.UNCONFIRMED, "forever" to Problem.UNAVAILABLE)
        for ((name, problem) in none) assertEquals(listOf(null to problem), reasons(onThisDevice(name)))
    }

    @Test fun aWebsitesKeysHoldNoLongerThanTheirOwnRecord() {
        for (ttl in listOf(0, 90)) website(tlsa(key, ttl = ttl), at("8.8.8.8", ttl = 70), at6()) { result, _ ->
            assertEquals(ttl * 1000L, (result.getOrThrow().answer as HnsSites.Site).keysMs)
        }
    }

    @Test fun anAnswerHoldsUntilItsFirstRecordRunsOutButForAMinuteAtLeast() {
        for ((ttl, until) in listOf(90 to 90_000L, 0 to 60_000L)) {
            val answers = listOf(
                listOf(reply("_dnslink.sample", "dnslink=/ipfs/$cid", ttl = 120), nothing(ttl = ttl)),
                noLink + listOf(tlsa(key, ttl = ttl), at("8.8.8.8", ttl = 120), at6(ttl = 120)),
                noLink + listOf(tlsa(key, ttl = 120), at("8.8.8.8", ttl = ttl), at6(ttl = 120)),
                noLink + listOf(tlsa(key, ttl = 120), at("8.8.8.8", ttl = 120), at6(ttl = ttl)),
            )
            for (replies in answers) visit(replies, emptyList()) { result, _, _ ->
                assertEquals(until, result.getOrThrow().answer.expiresMs)
            }
        }
    }

    @Test fun anAddressOfTheWrongLengthIsAnInvalidAnswer() {
        val wrong = listOf(
            listOf(at("2001:4860:4860::8888"), at6()),
            listOf(at("8.8.8.8"), at6("8.8.8.8")),
        )
        for (replies in wrong) visit(noLink + tlsa(key) + replies, listOf(MockResponse().setResponseCode(502))) { result, _, _ ->
            assertEquals(listOf("localhost" to Problem.INVALID, "127.0.0.1" to Problem.UNAVAILABLE), reasons(result))
        }
    }

    @Test fun aWebsiteNeedsASupportedKeyAndAPublicAddress() {
        fun pin(vararg data: Byte) = hnsReply("_443._tcp.sample", HnsDnsLink.TLSA, listOf(data))
        val unusable = listOf(
            // An authority's key, the whole certificate, SHA-512, a cut digest, and one that is too long.
            listOf(pin(2, 1, 1, *key)),
            listOf(pin(3, 0, 1, *key)),
            listOf(pin(3, 1, 2, *key, *key)),
            listOf(pin(3, 1, 1, *key.copyOf(31))),
            listOf(pin(3, 1, 1, *key, 0)),
            listOf(tlsa(key), at("127.0.0.1", "192.168.1.1", "100.64.0.1", "169.254.1.1", "224.0.0.1"), at6()),
            listOf(tlsa(key), at(), at6("::1", "fd00::1", "fe80::1", "64:ff9b::a00:1")),
        )
        for (replies in unusable) website(*replies.toTypedArray()) { result, _ ->
            assertEquals(listOf("localhost" to Problem.WEBSITE), reasons(result))
        }
    }

    // A URL reads these as IP addresses: https://0x7f.1/ is 127.0.0.1.
    @Test fun aNameThatEndsInANumberHasNoWebsite() = MockWebServer().use { server ->
        server.start()
        for (name in listOf("1", "a.1", "0x7f000001", "0x7f.0x1", "a.0x")) {
            val failure = assertThrows(HnsDnsLink.Failure::class.java) {
                runBlocking { HnsResolver.site(name, server.url("/dns-query"), { 0 }, client) }
            }
            assertEquals(Problem.MISSING, failure.problem)
        }
        assertEquals(0, server.requestCount)
    }

    @Test fun everyServerThatFailedIsNamed() =
        visit(
            listOf(MockResponse().setResponseCode(502)),
            listOf(MockResponse().setResponseCode(403)),
        ) { result, _, _ ->
            assertEquals(listOf("localhost" to Problem.UNAVAILABLE, "127.0.0.1" to Problem.REFUSED), reasons(result))
        }

    @Test fun theTestAsksForTheRootKeyAndNothingElse() {
        // The Handshake root's two keys, as a public resolver sent them.
        val keys = requireNotNull(
            (
                "AACBoAABAAIAAAAAAAAwAAEAADAAAQAAHMsARAEBAw1P1xREnYz8zP2rpSxk1j46ynK+P5S/62CutaQu09DCBT9e7liTSXTZ" +
                    "Kfm5rbEBB8RgjNE7q/mID4F6Mx4TA0/hAAAwAAEAABzLAEQBAAMNI5nPs6clFa1gnwn9IpVDGdJLfEONzgD1NcfuEwEI" +
                    "VuIoHdZGgvVblsLNbRO+spW3nQYHg92svhy1HOjTiFBIsQ=="
                ).decodeBase64(),
        ).toByteArray()
        fun check(response: MockResponse): Boolean = MockWebServer().use { server ->
            server.enqueue(response)
            server.start()
            val works = runBlocking { HnsResolver.servesHandshake(server.url("/dns-query"), client) }
            val question = ByteArray(12) + byteArrayOf(0, 0, 48, 0, 1)
            question[2] = 1
            question[3] = 0x20
            question[5] = 1
            val parameter = question.toByteString().base64Url().trimEnd('=')
            assertEquals("/dns-query?dns=$parameter", server.takeRequest().path)
            assertEquals(1, server.requestCount)
            works
        }
        assertTrue(check(message(keys)))
        // The last byte of the key that signs, and the flag that says it does.
        for (at in listOf(95, 29)) assertFalse(check(message(keys.copyOf().apply { this[at] = (this[at] + 1).toByte() })))
        val failure = assertThrows(HnsDnsLink.Failure::class.java) { check(MockResponse().setResponseCode(403)) }
        assertEquals(Problem.REFUSED, failure.problem)
    }

    @Test fun theOrderChangesOnlyWhereThereIsRoom() {
        val urls = listOf("a", "b", "c")
        assertEquals(listOf("b", "a", "c"), HnsResolver.moved(urls, "b", -1))
        assertEquals(listOf("a", "c", "b"), HnsResolver.moved(urls, "b", 1))
        for ((url, by) in listOf("a" to -1, "c" to 1, "x" to 1)) assertEquals(urls, HnsResolver.moved(urls, url, by))
    }
}
