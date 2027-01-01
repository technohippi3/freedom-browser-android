package baby.freedom.mobile.browser

import android.content.Context
import android.content.SharedPreferences
import android.net.http.SslError
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import baby.freedom.mobile.R
import baby.freedom.mobile.browser.HnsDnsLink.Failure
import baby.freedom.mobile.l10n.Strings
import java.io.ByteArrayInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.URL
import java.util.concurrent.ConcurrentHashMap
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import okhttp3.Call
import okhttp3.HttpUrl
import okio.ByteString
import okio.ByteString.Companion.toByteString

/**
 * Ordinary websites on Handshake names (#1478): `hns://name/…` for the
 * user, `https://name/…` in the WebView.
 *
 * System DNS doesn't know such a name, and no authority certifies it. So
 * the WebView's proxy override ([TorRouting.routeSites]) sends these hosts
 * to [HnsProxy], which connects to the address that the lookup gave, and a
 * tab takes a certificate only if it has the key that the lookup gave
 * ([accepts]). Nothing else in the certificate counts (DANE-EE, RFC 7671
 * section 5.1).
 *
 * A host is open from the user's confirmation, or from a later visit
 * that needs none ([HnsConfirmed]), until the last tab that
 * showed it closes, its key changes, Tor is switched on or the Beta off.
 * Afterwards it is refused, never left to system DNS: by [refusalFor],
 * and by the proxy whatever that doesn't see, such as a WebSocket of a
 * page still on the screen. What [TorRouting] can't keep from system DNS
 * either, WebRTC server names, is the same here, and with Tor on the
 * override is Tor's alone.
 *
 * No such site gets a wallet or a client certificate ([isSite]), or
 * anything that one with another key, or a server in the local network,
 * stored under its name. With a resolver, all of this rests on its word:
 * then a site can't ask for the camera or the like either ([isChecked]).
 */
internal object HnsSites {
    data class Site(
        val host: String,
        /** Who gave the records: a resolver, or for `null` the node on this device. */
        val resolver: HttpUrl?,
        /** SHA-256 of each public key its certificate may have (TLSA 3 1 1). */
        val keys: Set<ByteString>,
        val addresses: List<InetAddress>,
        override val expiresMs: Long,
        /** Until when [keys] hold. After that they are asked for again before a new connection. */
        val keysMs: Long = expiresMs,
    ) : HnsDnsLink.Destination {
        /** After no answer could be had: when to ask again at the earliest. */
        @Volatile internal var retryMs = Long.MIN_VALUE
    }

    /** Confirmed, and on the way to [proxy]. */
    private val open = ConcurrentHashMap<String, Site>()

    /** Closed because another key turned up, until the user opens them again. */
    private val otherKey = ConcurrentHashMap.newKeySet<String>()

    /** The hosts each regular tab showed, or is about to. Main thread. */
    private val held = HashMap<Long, MutableSet<String>>()
    private val opening = Mutex()

    /** Started with the first website, and kept: no other app must get its port while the WebView may send names there. */
    @Volatile private var proxy: HnsProxy? = null

    private var app: Context? = null

    /** Each host that was ever opened, with the keys it had last, until the browsing data is cleared. */
    private var saved: SharedPreferences? = null

    /** The top-level names of those hosts. */
    private val roots: MutableSet<String> by lazy {
        ConcurrentHashMap.newKeySet<String>().apply {
            // A name can have become an ordinary domain ending since.
            saved?.all?.keys?.map(::rootOf)?.filterNotTo(this, PublicSuffixList::isIcannTld)
        }
    }

    // Swapped in tests.
    internal var calls: Call.Factory = HnsResolver.client
    internal var clock: () -> Long = SystemClock::elapsedRealtime
    internal var newProxy: ((String) -> List<InetAddress>) -> HnsProxy = { HnsProxy(it) }
    internal var wipe: suspend (Context, String) -> Boolean = ::wipeData

    /** What was stored under the name, and what the site or a frame on it was allowed, isn't for whoever has it now. */
    private suspend fun wipeData(context: Context, origin: String) =
        SiteData.delete(context, origin, "$origin/", private = false) && SitePermissionBroker.get(context).revokeAllFor(origin)

    /** Before any page loads. */
    fun init(context: Context) {
        if (app != null) return
        app = context.applicationContext
        saved = context.applicationContext.getSharedPreferences("hns_sites", Context.MODE_PRIVATE)
    }

    private fun rootOf(host: String) = host.substringAfterLast('.')

    /** The host of an [origin] (a [permissionOriginKey]), without its port. */
    private fun hostOf(origin: String) = origin.substringAfter("://").substringBefore(':').removeSuffix(".")

    /** Whether [originKey] (a [permissionOriginKey]) is under a top-level name that was opened as a Handshake one. */
    fun isSite(originKey: String): Boolean = rootOf(hostOf(originKey)) in roots

    /** Whether [url] is there, on any host, scheme and port. */
    fun has(url: String): Boolean = permissionOriginKey(url)?.let(::isSite) == true

    /** The open site that [url] is on, or `null`. Any thread. */
    private fun siteAt(url: String?): Site? {
        val web = if (url?.startsWith("wss://", ignoreCase = true) == true) "https" + url.substring(3) else url
        // The key has no default port, so that any other one finds nothing here.
        val origin = permissionOriginKey(web)?.takeIf { it.startsWith("https://") } ?: return null
        return if (TorRouting.isEnabled) null else open[origin.substring(8)]
    }

    fun isOpen(host: String): Boolean = siteAt("https://$host") != null

    /** Whether [originKey] (a [permissionOriginKey]) is an open site whose records the node on this device checked. */
    fun isChecked(originKey: String): Boolean = siteAt(originKey)?.let { it.resolver == null } == true

    /** [isChecked] for an `hns://` address. */
    fun checkedHere(url: String): Boolean = HnsDnsLink.address(url)?.let { isChecked("https://" + it.host) } == true

    /** What the WebView loads for an `hns://` address, or `null` if its name was never opened here. */
    fun toLoadable(url: String): String? =
        HnsDnsLink.address(url)?.takeIf { rootOf(it.host) in roots }?.let { "https://" + it.host + it.tail.ifEmpty { "/" } }

    /** The `hns://` form of such a site's address, or `null` for any other, one with a port included. */
    fun displayUrlFor(url: String): String? {
        val host = permissionOriginKey(url)?.takeIf { it.startsWith("https://") && isSite(it) }?.substring(8) ?: return null
        if (':' in host || host.endsWith('.')) return null
        val address = url.trim()
        val end = address.indexOfAny(charArrayOf('/', '?', '#'), startIndex = 8)
        return "hns://" + host + if (end < 0) "" else address.substring(end)
    }

    /**
     * Opens [site] for [tab], after the user confirmed it. True once the
     * WebView sends its host to the proxy: a page asked for any earlier
     * would go to system DNS. That takes a moment, so [wanted] says at the
     * end whether the tab still waits for it. After a new key [renew] is
     * called for each tab that showed the host: its renderer still holds
     * scripts and pictures of the old one in memory, and another tab than
     * this one the page too. Main thread.
     */
    suspend fun open(
        context: Context,
        site: Site,
        tab: Long,
        renew: (Long) -> Unit,
        wanted: () -> Boolean,
    ): Boolean = opening.withLock {
        val host = site.host
        val origin = "https://$host"
        val through = proxy ?: try {
            newProxy(::addresses).also { proxy = it }
        } catch (_: IOException) {
            return false
        }
        var opened = false
        held.getOrPut(tab) { mutableSetOf() } += host
        try {
            val known = saved?.getString(host, null)?.split(' ').orEmpty()
            val newKey = site.keys.any { it.hex() !in known }
            if (newKey) {
                open[host]?.let { close(it) }
                if (!wipe(context, origin)) return false
            }
            if (!TorRouting.routeSites(context, TorRouting.Sites(through.port, roots + rootOf(host)))) return false
            // From here on the proxy has the name, whether it gets to open or not.
            roots += rootOf(host)
            // Meanwhile Tor can have been switched on or the Beta off, and the tab have closed or gone on.
            if (TorRouting.isEnabled || host !in held[tab].orEmpty() || !wanted()) return false
            // Nothing from here to the end waits. Grants and connections made with other records don't count for these.
            if (!clearGrants()) return false
            through.drop(host)
            saved?.edit()?.putString(host, site.keys.joinToString(" ") { it.hex() })?.apply()
            otherKey -= host
            open[host] = site
            opened = true
            if (newKey) {
                // What an old page still writes, and the tab's own storage, go with the next load.
                val showing = held.filterValues { host in it }.keys
                showing.forEach { SiteData.markCleanup(it, origin) }
                showing.forEach(renew)
            }
            true
        } finally {
            if (!opened) {
                held[tab]?.remove(host)
                release()
            }
        }
    }

    /** Closes every host that no tab holds any more. */
    private fun release() {
        val kept = held.values.flatten().toSet()
        for (site in open.values) if (site.host !in kept) close(site)
    }

    /** Any thread. */
    private fun close(site: Site, newKey: Boolean = false) {
        if (!open.remove(site.host, site)) return
        if (newKey) otherKey += site.host
        proxy?.drop(site.host)
        clearGrants()
    }

    /**
     * The WebView remembers each certificate it was told to accept for as
     * long as the app runs. False if it still does: [open] then goes no
     * further, while a closed site is refused anyway.
     */
    private fun clearGrants(): Boolean {
        val context = app ?: return true
        // Without a WebView, as during its update, this throws.
        fun clear() = runCatching {
            WebView(context).run {
                clearSslPreferences()
                destroy()
            }
        }.isSuccess
        return if (Looper.myLooper() == Looper.getMainLooper()) clear() else Handler(Looper.getMainLooper()).post { clear() }
    }

    /** Tor was switched on, or Handshake (Beta) off. Main thread. */
    fun closeAll() {
        held.clear()
        release()
    }

    /** Regular tab [tab] shows a page at [url]. Main thread. */
    fun shown(tab: Long, url: String?) {
        siteAt(url)?.let { held.getOrPut(tab) { mutableSetOf() } += it.host }
    }

    /** Main thread. */
    fun tabClosed(tab: Long) {
        if (held.remove(tab) != null) release()
    }

    /**
     * The browsing data was cleared. A page of such a site can still be on
     * the screen, so its name stays refused until the app is restarted.
     * Main thread.
     */
    fun forget() {
        closeAll()
        saved?.edit()?.clear()?.apply()
    }

    /**
     * Where the proxy connects for [host]: nowhere unless it is open. Once
     * the records have run out, whoever gave them is asked again, for the
     * keys alone while the rest still holds. While it can't be reached, or
     * doesn't vouch for its answer, there are no new connections. A site
     * whose name has no such records any more is closed, and so is one
     * that lost a confirmed key; one that gained a key goes on with those
     * the user confirmed.
     */
    internal fun addresses(host: String): List<InetAddress> {
        val site = open[host] ?: return emptyList()
        if (clock() < minOf(site.expiresMs, site.keysMs)) return site.addresses
        synchronized(site) {
            val now = open[host] ?: return emptyList()
            // Another connection has just asked.
            if (now !== site) return now.addresses
            if (clock() < site.retryMs) return emptyList()
            val fresh = try {
                runBlocking {
                    if (clock() >= site.expiresMs) {
                        HnsResolver.site(host, site.resolver, clock, calls)
                    } else {
                        val (keys, until) = HnsResolver.keys(host, site.resolver, clock, calls)
                        site.copy(keys = keys, keysMs = until)
                    }
                }
            } catch (failure: Failure) {
                if (failure.problem.conclusive) close(site) else site.retryMs = clock() + RETRY_MS
                return emptyList()
            } catch (_: IOException) {
                site.retryMs = clock() + RETRY_MS
                return emptyList()
            }
            if (!fresh.keys.containsAll(site.keys)) {
                close(site, newKey = true)
                return emptyList()
            }
            val next = fresh.copy(keys = site.keys)
            return if (open.replace(host, site, next)) next.addresses else emptyList()
        }
    }

    /** Whether a certificate that no authority vouches for has a key that the lookup gave for this site. */
    fun accepts(error: SslError, private: Boolean): Boolean {
        val key = error.certificate?.x509Certificate?.publicKey?.encoded ?: return false
        return accepts(error.url, key.toByteString().sha256(), private)
    }

    internal fun accepts(url: String?, key: ByteString, private: Boolean): Boolean {
        val site = siteAt(url)?.takeIf { !private } ?: return false
        if (key in site.keys) return true
        close(site, newKey = true)
        return false
    }

    /** Whether [url] is on a Handshake name but not on a site that is open to this tab. Any thread. */
    fun refuses(url: String, private: Boolean): Boolean = has(url) && (private || siteAt(url) == null)

    /** The answer to a request that [refuses] is true of, or `null` for any other. */
    fun refusalFor(req: WebResourceRequest, private: Boolean): WebResourceResponse? {
        val url = req.url?.toString()?.takeIf { refuses(it, private) } ?: return null
        val page = refusalPage(url, private) ?: return null
        val headers = mapOf("Cache-Control" to "no-store")
        if (!isDocumentRequest(req.isForMainFrame, req.requestHeaders)) {
            return WebResourceResponse(
                "text/plain", "utf-8", 502, "Handshake Name Not Open", headers, ByteArrayInputStream(ByteArray(0)),
            )
        }
        return WebResourceResponse(
            "text/html", "utf-8", 503, "Handshake Name Not Open",
            headers + (NAME_RESOLUTION_ERROR_HEADER to "hns_not_open"),
            ByteArrayInputStream(page.toByteArray()),
        )
    }

    /** The page in place of [url] on a Handshake name, or `null` for any other address. */
    fun refusalPage(url: String, private: Boolean): String? {
        val host = hostOf(permissionOriginKey(url)?.takeIf(::isSite) ?: return null)
        val address = escHtml(displayUrlFor(url) ?: "hns://$host")
        // A tab that Android closed, or that was restored: the name is looked up again right away.
        val again = !private && !TorRouting.isEnabled && host !in otherKey && !isOpen(host) &&
            displayUrlFor(url) != null && HnsConfirmed.has(host)
        val (title, text) = when {
            private || TorRouting.isEnabled ->
                Strings.get(R.string.hns_site_closed_title) to Strings.get(R.string.hns_unavailable)
            host in otherKey -> Strings.get(R.string.hns_site_key_title) to Strings.get(R.string.hns_site_key, escHtml(host))
            isOpen(host) -> Strings.get(R.string.hns_site_closed_title) to Strings.get(R.string.hns_site_https)
            again -> Strings.get(R.string.hns_site_closed_title) to Strings.get(R.string.hns_site_again, escHtml(host))
            else -> Strings.get(R.string.hns_site_closed_title) to Strings.get(R.string.hns_site_closed, escHtml(host))
        }
        return inPlaceErrorPageHtml(title, text, detailsHtml = address, retryHref = address, refreshSeconds = if (again) 0 else null)
    }

    /** A native fetch (a download, Save image) has neither the proxy nor the key, and would ask system DNS. */
    fun refuseFetch(url: URL) {
        if (has(url.toString())) throw IOException(Strings.get(R.string.library_download_scheme_unsupported, "hns"))
    }

    private const val RETRY_MS = 5_000L

    internal fun resetForTest() {
        open.clear()
        otherKey.clear()
        held.clear()
        roots.clear()
        proxy?.close()
        proxy = null
        app = null
        saved = null
        calls = HnsResolver.client
        clock = SystemClock::elapsedRealtime
        newProxy = { HnsProxy(it) }
        wipe = ::wipeData
    }
}
