package baby.freedom.mobile.browser

import baby.freedom.mobile.browser.HnsDnsLink.Problem
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.SocketPolicy
import okio.Buffer
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HnsResolverTest {
    private val cid = "bafkreiafamzsp5bapvbpmqgich7rdidmw4k7qj2p7247e54re6egincuuy"
    private val client = OkHttpClient.Builder().followRedirects(false).retryOnConnectionFailure(false).build()

    /** One TXT record with [text], or an authenticated "no such record". */
    private fun reply(owner: String, text: String?, flags: Int = 0x81a0): MockResponse {
        val out = ByteArrayOutputStream()
        with(DataOutputStream(out)) {
            write(HnsDnsLink.query(owner))
            writeShort(0xc00c)
            val data = text?.let { byteArrayOf(it.length.toByte()) + it.toByteArray() }
                ?: (ByteArray(21) + 60.toByte())
            writeShort(if (text != null) 16 else 6)
            writeShort(1)
            writeInt(60)
            writeShort(data.size)
            write(data)
        }
        val wire = out.toByteArray()
        wire[2] = (flags shr 8).toByte()
        wire[3] = flags.toByte()
        wire[if (text != null) 7 else 9] = 1
        return message(wire)
    }

    private fun message(wire: ByteArray) =
        MockResponse().setHeader("Content-Type", "application/dns-message").setBody(Buffer().write(wire))

    private fun link(content: String = "/ipfs/$cid") = reply("_dnslink.sample", "dnslink=$content")
    private fun nothing(owner: String = "sample") = reply(owner, null)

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
            assertEquals(cid, result.getOrThrow().answer.content)
            assertEquals(first.size to 2, a to b)
        }
    }

    @Test fun anAuthenticatedNoIsAnAnswer() {
        val answers = mapOf(
            Problem.MISSING to listOf(nothing("_dnslink.sample"), nothing()),
            Problem.UNSUPPORTED to listOf(link("/ipns/$cid"), nothing()),
            Problem.CONFLICT to listOf(link(), reply("sample", "dnslink=/ipfs/bafkreifhanafjxreb27yihhuexfntbbst2xdkva3yc6ai37pmfqaypreb4")),
        )
        for ((problem, first) in answers) visit(first, listOf(link(), nothing())) { result, _, second ->
            assertEquals(listOf("localhost" to problem), reasons(result))
            assertEquals(0, second)
        }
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
