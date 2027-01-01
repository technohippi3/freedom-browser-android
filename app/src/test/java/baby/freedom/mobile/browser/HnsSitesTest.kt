package baby.freedom.mobile.browser

import android.content.ContextWrapper
import androidx.webkit.ProxyConfig
import java.io.IOException
import java.net.InetAddress
import java.net.URL
import kotlinx.coroutines.runBlocking
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okio.ByteString
import okio.ByteString.Companion.toByteString
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test

class HnsSitesTest {
    private val context = ContextWrapper(null)
    private val real = TorRouting.setOverride
    private val applied = mutableListOf<ProxyConfig>()
    private val wiped = mutableListOf<String>()
    private var now = 0L
    private val key = ByteArray(32) { 1 }.toByteString()
    private val other = ByteArray(32) { 2 }.toByteString()
    private val address = InetAddress.getByName("8.8.8.8")
    private val refusing = "socks5://127.0.0.1:${TorRouting.REFUSE_PORT}"

    @Before fun start() {
        TorRouting.setOverride = { config, _, done ->
            applied += config
            done.run()
        }
        TorRouting.resetForTest(supported = true)
        HnsSites.resetForTest()
        HnsSites.clock = { now }
        HnsSites.calls = OkHttpClient()
        HnsSites.wipe = { _, origin -> wiped.add(origin) }
    }

    @After fun stop() {
        HnsSites.resetForTest()
        HnsNode.resetForTest()
        TorRouting.setOverride = real
        TorRouting.resetForTest(supported = null)
    }

    private fun open(
        host: String = "sample",
        keys: Set<ByteString> = setOf(key),
        tab: Long = 1,
        resolver: HttpUrl? = "https://resolver.example/dns-query".toHttpUrl(),
        renew: (Long) -> Unit = {},
        keysFor: Long = 60_000,
        wanted: () -> Boolean = { true },
    ) = runBlocking {
        val site = HnsSites.Site(host, resolver, keys, listOf(address), now + 60_000, now + keysFor)
        HnsSites.open(context, site, tab, renew, wanted)
    }

    private fun route() = applied.last().let { it.proxyRules.single().url to it.bypassRules }

    @Test fun onlyTheConfirmedHostIsOpen() {
        assertNull(HnsSites.toLoadable("hns://sample/a"))
        assertNull(HnsSites.displayUrlFor("https://sample/a"))
        assertTrue(open())
        assertEquals("https://sample/a?b#c", HnsSites.toLoadable("hns://sample/a?b#c"))
        assertEquals("https://sample/", HnsSites.toLoadable("hns://SAMPLE"))
        assertEquals("hns://sample/a?b#c", HnsSites.displayUrlFor("https://sample/a?b#c"))
        assertEquals("hns://sample/", HnsSites.displayUrlFor("https://sample:443/"))
        // Only what `hns://` can say: no port, no dot at the end.
        for (url in listOf("https://example.com/sample", "https://sample:8443/", "https://sample./")) assertNull(HnsSites.displayUrlFor(url))
        for (url in listOf("https://sample/", "https://sample:443/x", "wss://sample/ws")) assertTrue(url, HnsSites.accepts(url, key, false))
        val closed = listOf(
            "http://sample/", "ws://sample/", "https://sample:8443/", "https://sample./", "https://www.sample/", "https://example.com/", null,
        )
        for (url in closed) assertFalse("$url", HnsSites.accepts(url, key, false))
        assertFalse(HnsSites.accepts("https://sample/", key, private = true))
        assertEquals(listOf(address), HnsSites.addresses("sample"))
        for (host in listOf("www.sample", "sample.", "other")) assertEquals(emptyList<InetAddress>(), HnsSites.addresses(host))
    }

    @Test fun itsNeighboursGoToTheProxyTooButAreRefused() {
        assertTrue(open("docs.sample"))
        val (proxy, hosts) = route()
        assertTrue(proxy, proxy.startsWith("http://127.0.0.1:"))
        assertEquals(listOf("*.onion", "*.onion.", "sample", "sample.", "*.sample", "*.sample."), hosts)
        assertNull(HnsSites.refusalPage("https://example.com/", private = false))
        for (url in listOf("https://sample/", "https://www.sample/", "http://docs.sample/", "https://docs.sample:8443/")) {
            assertNotNull(url, HnsSites.refusalPage(url, private = false))
            assertTrue(url, HnsSites.refuses(url, private = false))
        }
        assertFalse(HnsSites.refuses("https://docs.sample/", private = false))
        assertTrue(HnsSites.refuses("https://docs.sample/", private = true))
        assertFalse(HnsSites.refuses("https://example.com/", private = true))
    }

    @Test fun whatTheNodeCheckedIsAskedForThereAgain() {
        val records = mapOf(
            HnsDnsLink.TLSA to listOf(byteArrayOf(3, 1, 1) + key.toByteArray()),
            HnsDnsLink.A to listOf(address.address),
            HnsDnsLink.AAAA to emptyList(),
        )
        val asked = mutableListOf<Int>()
        HnsNode.ask = { question ->
            val type = question[question.size - 3].toInt().also(asked::add)
            hnsReply(if (type == HnsDnsLink.TLSA) "_443._tcp.sample" else "sample", type, records.getValue(type)).getBody()!!.readByteArray()
        }
        assertTrue(open())
        assertEquals(PageConnection.Handshake, pageConnectionFor("hns://sample/a", errorPage = false, protocol = null))
        assertTrue(open(resolver = null))
        assertEquals(PageConnection.HandshakeChecked, pageConnectionFor("hns://sample/a", errorPage = false, protocol = null))
        assertFalse(HnsSites.checkedHere("hns://www.sample/"))
        assertEquals(listOf(address), HnsSites.addresses("sample"))
        assertEquals(emptyList<Int>(), asked)
        now = 60_000
        assertEquals(listOf(address), HnsSites.addresses("sample"))
        assertEquals(records.keys.toList(), asked)
        assertTrue(HnsSites.checkedHere("hns://sample/"))
    }

    @Test fun noWalletPasskeyOrSitePermission() {
        assertEquals("https://sample", providerOriginKey("https://sample/"))
        assertTrue(open())
        HnsSites.closeAll()
        // Closed or not: the page can still be on the screen.
        for (origin in listOf("https://sample", "https://www.sample")) {
            assertNull(providerOriginKey("$origin/"))
            assertNull(documentPermissionOrigin("$origin/"))
            assertNull(permissionScopeFor(origin, "https://example.com"))
            assertNull(permissionScopeFor("https://example.com", origin))
            assertTrue(Passkeys.withheld("$origin/"))
            assertTrue(Passkeys.withheld("blob:$origin/5f0c"))
        }
        // With the node's word it is a site like others while it is open, though still without a wallet.
        assertTrue(open(resolver = null))
        assertEquals("https://sample", documentPermissionOrigin("https://sample/a"))
        assertEquals("https://sample", sitePermissionOriginKey("https://sample"))
        assertEquals(PermissionScope("https://sample"), permissionScopeFor("https://sample/", "https://sample"))
        assertEquals(PermissionScope("https://example.com", "https://sample"), permissionScopeFor("https://example.com", "https://sample"))
        assertEquals("hns://sample", permissionOriginDisplay("https://sample"))
        assertNull(providerOriginKey("https://sample/"))
        assertNull(paymentLinkAsker("https://sample/"))
        assertTrue(Passkeys.withheld("https://sample/"))
        for (other in listOf("https://www.sample", "http://sample", "https://sample:8443")) assertNull(other, documentPermissionOrigin("$other/"))
        HnsSites.closeAll()
        assertNull(documentPermissionOrigin("https://sample/"))
        assertNull(permissionScopeFor("https://example.com", "https://sample"))
        assertEquals("https://example.com", providerOriginKey("https://example.com/"))
        assertFalse(Passkeys.withheld("https://example.com/"))
    }

    @Test fun aSiteIsOpenWhileATabHoldsIt() {
        assertTrue(open(tab = 1))
        HnsSites.shown(2, "https://sample/page")
        HnsSites.shown(3, "https://www.sample/page")
        HnsSites.tabClosed(1)
        assertTrue(HnsSites.isOpen("sample"))
        HnsSites.tabClosed(2)
        assertFalse(HnsSites.isOpen("sample"))
    }

    @Test fun aClosedSiteStaysWithTheProxyWhichRefusesIt() {
        assertTrue(open(tab = 1))
        val (proxy, _) = route()
        assertTrue(open("docs.other", tab = 2))
        val both = proxy to listOf("*.onion", "*.onion.") + listOf("sample", "other").flatMap { listOf(it, "$it.", "*.$it", "*.$it.") }
        assertEquals(both, route())
        HnsSites.tabClosed(1)
        assertFalse(HnsSites.isOpen("sample"))
        assertEquals(emptyList<InetAddress>(), HnsSites.addresses("sample"))
        assertTrue(HnsSites.isOpen("docs.other"))
        HnsSites.closeAll()
        assertFalse(HnsSites.isOpen("docs.other"))
        assertEquals(both, route())
    }

    @Test fun torTakesTheWholeOverrideBack() {
        assertTrue(open())
        TorRouting.setEnabled(context, true)
        assertFalse(HnsSites.isOpen("sample"))
        assertFalse(HnsSites.accepts("https://sample/", key, false))
        assertEquals(refusing to listOf("*.onion", "*.onion."), route())
        assertFalse(open("other"))
        HnsSites.closeAll()
        // Off again: back to the proxy, where nothing is open and nothing was added.
        TorRouting.setEnabled(context, false)
        assertFalse(HnsSites.isOpen("sample"))
        assertEquals(listOf("*.onion", "*.onion.", "sample", "sample.", "*.sample", "*.sample."), route().second)
    }

    @Test fun whatChangesMeanwhileStopsTheOpening() {
        val changes = listOf<() -> Boolean>(
            { TorRouting.setEnabled(context, true); true },
            { HnsSites.closeAll(); true },
            // Its old data couldn't be deleted.
            { false },
        )
        for (change in changes) {
            HnsSites.wipe = { _, _ -> change() }
            assertFalse(open())
            TorRouting.setEnabled(context, false)
            assertFalse(HnsSites.isOpen("sample"))
        }
        HnsSites.wipe = { _, _ -> true }
        // The user went on. Its name is with the proxy by now, and refused there.
        assertFalse(open(wanted = { false }))
        assertFalse(HnsSites.isOpen("sample"))
        assertTrue(HnsSites.refuses("https://sample/", private = false))
        assertTrue(open())
    }

    @Test fun nothingIsOpenBeforeTheWebViewConfirms() {
        TorRouting.setOverride = { _, _, _ -> throw IllegalStateException("WebView busy") }
        assertFalse(open())
        assertFalse(HnsSites.isOpen("sample"))
        TorRouting.setOverride = { config, _, done ->
            applied += config
            done.run()
        }
        TorRouting.setEnabled(context, false)
        assertEquals(refusing to listOf("*.onion", "*.onion."), route())
        // The tab closes while the WebView is still changing its rules.
        TorRouting.setOverride = { config, _, done ->
            if (config.bypassRules.size > 2) HnsSites.tabClosed(1)
            done.run()
        }
        assertFalse(open())
        assertFalse(HnsSites.isOpen("sample"))
        TorRouting.resetForTest(supported = false)
        assertFalse(open())
    }

    @Test fun anotherKeyClosesTheSite() {
        assertTrue(open())
        assertFalse(HnsSites.accepts("https://sample/", other, false))
        assertFalse(HnsSites.isOpen("sample"))
        assertFalse(HnsSites.accepts("https://sample/", key, false))
        assertEquals(emptyList<InetAddress>(), HnsSites.addresses("sample"))
        // Still refused by the proxy, never left to system DNS.
        assertTrue("sample" in route().second)
        assertTrue(open(keys = setOf(other)))
        assertTrue(HnsSites.accepts("https://sample/", other, false))
    }

    @Test fun anotherKeyFindsNothingOfTheLast() {
        val renewed = mutableSetOf<Long>()
        assertTrue(open(tab = 1))
        HnsSites.shown(2, "https://sample/page")
        HnsSites.shown(3, "https://other/page")
        HnsSites.wipe = { _, origin ->
            assertFalse("closed first", HnsSites.isOpen("sample"))
            wiped.add(origin)
        }
        assertTrue(open(keys = setOf(other), tab = 1, renew = renewed::add))
        assertEquals(listOf("https://sample", "https://sample"), wiped)
        assertEquals(setOf(1L, 2L), renewed)
    }

    private fun pins(vararg keys: ByteString, ttl: Int = 60) =
        hnsReply("_443._tcp.sample", HnsDnsLink.TLSA, keys.map { byteArrayOf(3, 1, 1) + it.toByteArray() }, ttl = ttl)
    private fun at(ip: String) = hnsReply("sample", HnsDnsLink.A, listOf(InetAddress.getByName(ip).address))
    private val noV6 get() = hnsReply("sample", HnsDnsLink.AAAA, emptyList())

    /** The records ran out, and the same resolver says this now. */
    private fun refresh(vararg replies: MockResponse, after: Long = 60_000, check: (MockWebServer) -> Unit) = MockWebServer().use { server ->
        replies.forEach(server::enqueue)
        server.start()
        assertTrue(open(resolver = server.url("/dns-query"), keysFor = after))
        assertEquals(listOf(address), HnsSites.addresses("sample"))
        assertEquals(0, server.requestCount)
        now += after
        check(server)
    }

    @Test fun theSameResolverIsAskedAgainOnceTheRecordsRanOut() =
        refresh(pins(key, other), at("8.8.4.4"), noV6) { server ->
            repeat(2) { assertEquals(listOf("8.8.4.4"), HnsSites.addresses("sample").map { it.hostAddress }) }
            assertEquals(3, server.requestCount)
            assertTrue(HnsSites.accepts("https://sample/", key, false))
            // A key that was only added was never confirmed.
            assertFalse(HnsSites.accepts("https://sample/", other, false))
        }

    @Test fun theKeysAreAskedForAloneWhileTheRestHolds() =
        refresh(pins(key, other, ttl = 0), pins(key), after = 5_000) { server ->
            // A lifetime of 0 is enough for the connection that waits, but not for the next.
            repeat(3) { assertEquals(listOf(address), HnsSites.addresses("sample")) }
            assertEquals(2, server.requestCount)
            assertFalse(HnsSites.accepts("https://sample/", other, false))
        }

    @Test fun aKeyThatIsGoneClosesTheSite() {
        val answers = listOf(
            60_000L to arrayOf(pins(other), at("8.8.8.8"), noV6),
            60_000L to arrayOf(pins()),
            5_000L to arrayOf(pins(other)),
            5_000L to arrayOf(pins()),
        )
        for ((after, replies) in answers) refresh(*replies, after = after) { server ->
            assertEquals(emptyList<InetAddress>(), HnsSites.addresses("sample"))
            assertFalse(HnsSites.isOpen("sample"))
            assertEquals(replies.size, server.requestCount)
        }
    }

    @Test fun withoutAnAuthenticatedAnswerOnlyNewConnectionsStop() {
        val unconfirmed = hnsReply("_443._tcp.sample", HnsDnsLink.TLSA, listOf(byteArrayOf(3, 1, 1) + key.toByteArray()), flags = 0x8180)
        for (none in listOf(MockResponse().setResponseCode(502), unconfirmed)) refresh(none, pins(key), at("8.8.4.4"), noV6) { server ->
            repeat(2) { assertEquals(emptyList<InetAddress>(), HnsSites.addresses("sample")) }
            assertEquals(1, server.requestCount)
            assertTrue(HnsSites.isOpen("sample"))
            now += 5_000
            assertEquals(listOf("8.8.4.4"), HnsSites.addresses("sample").map { it.hostAddress })
        }
    }

    @Test fun nothingIsFetchedOutsideTheWebView() {
        assertTrue(open())
        HnsSites.closeAll()
        assertEquals(DownloadTarget.Unsupported("hns", "hns://sample/file?x"), classifyDownloadUrl("https://sample/file?x"))
        assertEquals(DownloadTarget.Unsupported("hns", "http://sample/file"), classifyDownloadUrl("http://sample/file"))
        // A redirect can still lead there.
        for (url in listOf("https://sample/a", "http://sample/a", "https://www.sample:8443/a")) {
            assertThrows(url, IOException::class.java) { TorRouting.openConnection(URL(url)) }
        }
        TorRouting.openConnection(URL("https://example.com/"))
    }

    @Test fun linksStayInTheBrowser() {
        assertEquals(ExternalLinkVerdict.NotExternal, externalLinkVerdict("hns://sample/", true, true) { true })
        assertTrue(submitDetourForNavigation("hns://sample/", isForMainFrame = true))
        assertFalse(submitDetourForNavigation("hns://sample/", isForMainFrame = false))
        assertEquals("hns://docs.sample", AddressLabel.resting("hns://docs.sample/page?q"))
        assertEquals(PageConnection.Handshake, pageConnectionFor("hns://docs.sample/", errorPage = false, protocol = null))
        assertNull(homeScreenShortcutTarget("hns://docs.sample/", private = false, errorPage = false))
    }
}
