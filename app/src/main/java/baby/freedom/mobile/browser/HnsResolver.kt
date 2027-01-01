package baby.freedom.mobile.browser

import baby.freedom.mobile.browser.HnsDnsLink.Destination
import baby.freedom.mobile.browser.HnsDnsLink.Failure
import baby.freedom.mobile.browser.HnsDnsLink.Problem
import baby.freedom.mobile.browser.HnsDnsLink.Reply
import baby.freedom.mobile.chains.RpcUrls
import baby.freedom.mobile.chains.rpc.PinnedHttpTransport
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.suspendCancellableCoroutine
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * Looks Handshake names up: on this device ([HnsNode]), or at a
 * DNS-over-HTTPS server. Everywhere here a server that is `null` stands for
 * the node on this device.
 */
internal object HnsResolver {
    /** Dedicated transport. Do not attach browser cookies, follow redirects or log the query. */
    internal val client by lazy {
        OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .retryOnConnectionFailure(false)
            .callTimeout(10, TimeUnit.SECONDS)
            .build()
    }

    /** The rules for any server address a person types ([RpcUrls]: no LAN host), and HTTPS with a path. */
    fun endpoint(raw: String): HttpUrl? {
        if (!raw.startsWith("https://") || raw.length > 512 || raw.any { it.code !in 33..126 || it in "\\@#?" }) return null
        if (RpcUrls.normalize(raw) != raw) return null
        return raw.toHttpUrlOrNull()?.takeIf {
            it.isHttps && it.username.isEmpty() && it.password.isEmpty() &&
                it.encodedPath != "/" && !hostMayBeOnion(it.host) && it.host.trimEnd('.') != "onion"
        }
    }

    const val MAX_SAVED = 5

    /** What of a saved list can be asked. */
    fun usable(urls: List<String>): List<String> = urls.filter { endpoint(it) != null }.distinct().take(MAX_SAVED)

    /** [urls] with one of them moved up (-1) or down (+1), where there is a place to move to. */
    fun moved(urls: List<String>, url: String, by: Int): List<String> {
        val from = urls.indexOf(url)
        if (from < 0 || from + by !in urls.indices) return urls
        return (urls - url).toMutableList().apply { add(from + by, url) }
    }

    /** An answer, and the host of the server that gave it. */
    data class Attested(val answer: Destination, val host: String?) {
        /** What opens for [address], whose name was looked up. */
        fun uriFor(address: HnsDnsLink.Address): String = when (answer) {
            is HnsDnsLink.Answer -> answer.uri + address.tail
            is HnsSites.Site -> "hns://" + address.host + address.tail
        }
    }

    /** No answer: why, for each server that was asked. */
    class Unanswered(val reasons: List<Pair<String?, Problem>>) : Exception()

    /** Asks [servers] in order. Each gets every question, so an answer never mixes the words of two. */
    internal suspend fun resolve(
        name: String,
        servers: List<HttpUrl?>,
        clock: () -> Long,
        calls: Call.Factory,
    ): Attested {
        val reasons = mutableListOf<Pair<String?, Problem>>()
        for (server in servers) {
            val problem = try {
                val answer = try {
                    HnsDnsLink.resolve(name, clock) { ask(it, server, clock, calls) }
                } catch (none: Failure) {
                    // A name without a link can still have an ordinary website.
                    if (none.problem != Problem.MISSING) throw none
                    site(name, server, clock, calls)
                }
                return Attested(answer, server?.host)
            } catch (failure: Failure) {
                failure.problem
            } catch (_: IOException) {
                Problem.UNAVAILABLE
            }
            reasons += server?.host to problem
            // "No link" is an answer too. Don't go on until some server says something else.
            if (problem.conclusive) break
        }
        throw Unanswered(reasons)
    }

    /** The digest of the key that signs the Handshake root, fixed by the protocol (DS 35215 13 2). */
    private const val ROOT_KEY = "7c50ea94a63aeecb65b510d1eac1846c973a89d4ab292287d5a4d715136b57a3"

    /** Whether a server answers from the Handshake root. Asks for the root's key, so it learns no name. */
    internal suspend fun servesHandshake(server: HttpUrl, calls: Call.Factory): Boolean {
        val call = calls.newCall(question("", HnsDnsLink.DNSKEY, server))
        val keys = request(call) { wire, age -> HnsDnsLink.parse("", HnsDnsLink.DNSKEY, wire, 0, age) }.data
        // A DS digest covers the owner, here the one zero byte of the root, and the key record.
        return keys.any { (byteArrayOf(0) + it).toByteString().sha256().hex() == ROOT_KEY }
    }

    /** A URL reads such a last label as an IP address. */
    private val number = Regex("[0-9]+|0x[0-9a-f]*")

    private suspend fun records(owner: String, type: Int, server: HttpUrl?, clock: () -> Long, calls: Call.Factory): HnsDnsLink.Records {
        val started = clock()
        return answer(owner, type, server, calls) { wire, age -> HnsDnsLink.parse(owner, type, wire, started, age) }
    }

    private suspend fun <T> answer(
        owner: String, type: Int, server: HttpUrl?, calls: Call.Factory, parse: (wire: ByteArray, ageSeconds: Long) -> T,
    ): T =
        if (server == null) parse(HnsNode.ask(HnsDnsLink.query(owner, type)), 0)
        else request(calls.newCall(question(owner, type, server)), parse)

    /** SHA-256 of each public key a website's certificate may have (DANE-EE, TLSA 3 1 1), and until when that holds. */
    internal suspend fun keys(host: String, server: HttpUrl?, clock: () -> Long, calls: Call.Factory): Pair<Set<ByteString>, Long> {
        val pins = records("_443._tcp.$host", HnsDnsLink.TLSA, server, clock, calls)
        if (pins.data.isEmpty()) throw Failure(Problem.MISSING)
        val keys = pins.data.map { it.toByteString() }.filter { it.size == 35 && it.startsWith(DANE_EE_KEY) }
            .mapTo(linkedSetOf()) { it.substring(3) }
        if (keys.isEmpty()) throw Failure(Problem.WEBSITE)
        return keys to pins.expiresMs
    }

    /** The website on a name: its keys, and where it is. */
    internal suspend fun site(host: String, server: HttpUrl?, clock: () -> Long, calls: Call.Factory): HnsSites.Site {
        if (number.matches(host.substringAfterLast('.'))) throw Failure(Problem.MISSING)
        val (keys, keysUntil) = keys(host, server, clock, calls)
        // A network can have either kind of address only, so both are asked for.
        val v4 = records(host, HnsDnsLink.A, server, clock, calls)
        val v6 = records(host, HnsDnsLink.AAAA, server, clock, calls)
        if (v4.data.any { it.size != 4 } || v6.data.any { it.size != 16 }) throw Failure(Problem.INVALID)
        val addresses = (v4.data + v6.data).map(InetAddress::getByAddress)
            .filter { PinnedHttpTransport.allowed(it, loopbackUrl = false) }
        if (addresses.isEmpty()) throw Failure(Problem.WEBSITE)
        val expiry = maxOf(minOf(keysUntil, v4.expiresMs, v6.expiresMs), clock() + LEAST_MS)
        return HnsSites.Site(host, server, keys, addresses, expiry, keysUntil)
    }

    /**
     * How long any answer can be confirmed. A caching resolver also hands out a record's last seconds, too few to
     * read them. Before it connects, [HnsSites] asks again for a website's keys that have run out by then.
     */
    private const val LEAST_MS = 60_000L

    /** Usage 3, selector 1, matching type 1: the SHA-256 of the site's own public key follows. */
    private val DANE_EE_KEY = byteArrayOf(3, 1, 1).toByteString()

    private suspend fun ask(owner: String, server: HttpUrl?, clock: () -> Long, calls: Call.Factory): Reply {
        val started = clock()
        return answer(owner, HnsDnsLink.TXT, server, calls) { wire, age ->
            HnsDnsLink.parse(owner, wire, started, age).let { it.copy(expiresMs = maxOf(it.expiresMs, started + LEAST_MS)) }
        }
    }

    private fun question(owner: String, type: Int, server: HttpUrl): Request {
        val parameter = HnsDnsLink.query(owner, type).toByteString().base64Url().trimEnd('=')
        return Request.Builder()
            .url(server.newBuilder().addQueryParameter("dns", parameter).build())
            .header("Accept", "application/dns-message")
            .header("Accept-Encoding", "identity")
            .header("Cache-Control", "no-cache")
            .build()
    }

    internal suspend fun <T> request(call: Call, parse: (wire: ByteArray, ageSeconds: Long) -> T): T =
        suspendCancellableCoroutine { pending ->
            pending.invokeOnCancellation { call.cancel() }
            call.enqueue(object : Callback {
                override fun onFailure(call: Call, e: IOException) {
                    pending.resumeWith(Result.failure(e))
                }

                override fun onResponse(call: Call, response: Response) {
                    pending.resumeWith(runCatching { response.use { read(it, parse) } })
                }
            })
        }

    private fun <T> read(response: Response, parse: (ByteArray, Long) -> T): T {
        when (response.code) {
            200 -> Unit
            401, 403, 429 -> throw Failure(Problem.REFUSED)
            else -> throw Failure(Problem.UNAVAILABLE)
        }
        val type = response.headers("Content-Type").singleOrNull()?.substringBefore(';')?.trim()
        if (!type.equals("application/dns-message", ignoreCase = true) ||
            response.headers("Content-Encoding").any { !it.equals("identity", true) }
        ) throw Failure(Problem.INVALID)
        val age = response.headers("Age").let {
            if (it.isEmpty()) 0L else it.singleOrNull()?.toLongOrNull() ?: throw Failure(Problem.INVALID)
        }
        val source = response.body?.source() ?: throw Failure(Problem.INVALID)
        if (source.request(HnsDnsLink.MAX_BYTES.toLong() + 1)) throw Failure(Problem.INVALID)
        return parse(source.readByteArray(), age)
    }
}
