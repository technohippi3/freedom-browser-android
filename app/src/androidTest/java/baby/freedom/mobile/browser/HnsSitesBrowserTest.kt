package baby.freedom.mobile.browser

import android.os.SystemClock
import android.util.Log
import android.webkit.WebView
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assertTextContains
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.core.view.allViews
import androidx.test.ext.junit.runners.AndroidJUnit4
import baby.freedom.mobile.R
import baby.freedom.mobile.data.SitePermissionStore
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.Proxy
import java.net.Socket
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CountDownLatch
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import okhttp3.OkHttpClient
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.Buffer
import okio.ByteString
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Websites on Handshake names in the whole browser: a self-signed site, the
 * resolver that announces its key, and the app's own proxy between the two.
 * Only the last step is replaced: the proxy dials the local site.
 */
@RunWith(AndroidJUnit4::class)
class HnsSitesBrowserTest : HnsBrowser() {
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val doh = MockWebServer()
    private val questions = ConcurrentLinkedQueue<String>()
    private val proxied = ConcurrentLinkedQueue<String>()
    private val requests = ConcurrentLinkedQueue<String>()
    private lateinit var calls: OkHttpClient
    private lateinit var site: MockWebServer

    /** The digests the resolver announces. */
    @Volatile private var keys = emptyList<ByteString>()
    private var asksForCertificate = false

    /** What the resolver says instead of an answer. */
    @Volatile private var trouble: MockResponse? = null

    /** What it waits for before it says anything. */
    @Volatile private var hold: CountDownLatch? = null
    @Volatile private var ahead = 0L

    private fun digest(cert: HeldCertificate) = cert.certificate.publicKey.encoded.toByteString().sha256()

    @Before fun start() {
        val cert = HeldCertificate.Builder().addSubjectAlternativeName("127.0.0.1").build()
        doh.useHttps(HandshakeCertificates.Builder().heldCertificate(cert).build().sslSocketFactory(), false)
        doh.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                hold?.await()
                trouble?.let { return it }
                val reply = answer(requireNotNull(request.requestUrl?.queryParameter("dns")?.decodeBase64()).toByteArray())
                return MockResponse().setHeader("Content-Type", "application/dns-message").setBody(Buffer().write(reply))
            }
        }
        doh.start(loopback, 0)
        val trust = HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        calls = HnsResolver.client.newBuilder()
            .sslSocketFactory(trust.sslSocketFactory(), trust.trustManager)
            .proxy(Proxy.NO_PROXY)
            .build()
        ui.runOnUiThread {
            TorRouting.init(ui.activity)
            HnsSites.init(ui.activity)
            HnsConfirmed.init(ui.activity)
        }
        HnsSites.calls = calls
        HnsSites.clock = { SystemClock.elapsedRealtime() + ahead }
        HnsSites.newProxy = { addresses ->
            HnsProxy({ host -> addresses(host).also { proxied += host } }) { Socket(loopback, site.port) }
        }
    }

    @After fun stop() {
        ui.runOnUiThread {
            HnsSites.forget()
            HnsSites.resetForTest()
            HnsConfirmed.forget()
            HnsConfirmed.resetForTest()
            HnsNode.resetForTest()
        }
        Log.i("HnsTest", "questions=$questions proxied=$proxied requests=$requests")
        for (server in listOf(doh, site)) runCatching { server.shutdown() }
    }

    /** TLSA and A for `sample48`, an authenticated "no such record" for anything else. */
    private fun answer(query: ByteArray): ByteArray {
        val labels = mutableListOf<String>()
        var at = 12
        while (query[at] > 0) {
            labels += String(query, at + 1, query[at].toInt())
            at += query[at] + 1
        }
        val type = query[at + 2].toInt()
        val owner = labels.joinToString(".")
        questions += "$owner $type"
        val records = when ("$owner $type") {
            "_443._tcp.sample48 52" -> keys.map { byteArrayOf(3, 1, 1) + it.toByteArray() }
            "sample48 1" -> listOf(byteArrayOf(8, 8, 8, 8))
            else -> emptyList()
        }
        val out = ByteArrayOutputStream()
        with(DataOutputStream(out)) {
            write(query)
            for (data in records.ifEmpty { listOf(ByteArray(21) + 60.toByte()) }) {
                writeShort(0xc00c)
                writeShort(if (records.isEmpty()) 6 else type)
                writeShort(1)
                writeInt(60)
                writeShort(data.size)
                write(data)
            }
        }
        val wire = out.toByteArray()
        wire[2] = 0x81.toByte()
        wire[3] = 0xa0.toByte()
        wire[if (records.isEmpty()) 9 else 7] = maxOf(records.size, 1).toByte()
        return wire
    }

    private fun serve(cert: HeldCertificate) {
        site = MockWebServer().apply {
            useHttps(HandshakeCertificates.Builder().heldCertificate(cert).build().sslSocketFactory(), false)
            if (asksForCertificate) requestClientAuth()
            dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse {
                    requests += "${request.method} ${request.path} ${request.body.readUtf8()}".trim()
                    fun send(type: String, body: String) =
                        MockResponse().setHeader("Content-Type", type).setHeader("Cache-Control", "max-age=3600").setBody(body)
                    fun go(to: String) = MockResponse().setResponseCode(302).setHeader("Location", to)
                    return when (request.requestUrl?.encodedPath) {
                        "/" -> send("text/html", PAGE)
                        "/start" -> go("https://sample48/?q")
                        "/insecure" -> go("http://sample48/")
                        "/form" -> send("text/html", "<title>form ${request.method}</title>")
                        "/img.svg" -> send("image/svg+xml", """<svg xmlns="http://www.w3.org/2000/svg" width="7" height="5"/>""")
                        "/app.js" -> send("text/javascript", SCRIPT)
                        "/sw.js" -> send("text/javascript", "self.addEventListener('fetch', () => {})")
                        "/api" -> send("text/plain", "posted")
                        "/ws" -> MockResponse().withWebSocketUpgrade(object : WebSocketListener() {
                            override fun onOpen(webSocket: WebSocket, response: Response) {
                                webSocket.send("hello")
                            }

                            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                                webSocket.close(1000, null)
                            }
                        })
                        else -> MockResponse().setResponseCode(404)
                    }
                }
            }
            start(loopback, 0)
        }
    }

    private fun start(address: String, cert: HeldCertificate) {
        serve(cert)
        show(calls = calls)
        save(listOf("https://127.0.0.1:${doh.port}/dns-query"))
        enter(value = address)
        confirm()
    }

    /** From the prompt to the website, with the key that the resolver gives now. One for a [known] name has looked it up. */
    private fun confirm(known: Boolean = false) {
        val open = label(R.string.hns_site_open)
        if (!known) {
            ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_lookup)).fetchSemanticsNodes().size == 1 }
            ui.onNodeWithText(label(R.string.hns_lookup)).performClick()
        }
        ui.waitUntil(15_000L) { ui.onAllNodesWithText(open).fetchSemanticsNodes().size == 1 }
        ui.onNodeWithText(ui.activity.getString(R.string.hns_site_address, "8.8.8.8")).assertExists()
        for (key in keys) ui.onNodeWithText(ui.activity.getString(R.string.hns_site_fingerprint, key.hex())).assertExists()
        ui.waitUntil(10_000L) { SemanticsProperties.Disabled !in ui.onNodeWithText(open).fetchSemanticsNode().config }
        ui.onNodeWithText(open).performTouchInput { click() }
    }

    private fun title() = ui.runOnUiThread { session.tabs.active.title.orEmpty() }

    private fun expectTitle(start: String): String {
        var seen = ""
        try {
            ui.waitUntil(20_000L) { title().also { seen = it }.startsWith(start) }
        } catch (late: Throwable) {
            throw AssertionError("Expected $start, title=$seen requests=$requests proxied=$proxied", late)
        }
        return seen
    }

    /** What the page at `/` with this [query] found. The one before it can still be there when this is called. */
    private fun page(query: String = "") = "done$query ".let { JSONObject(expectTitle(it).removePrefix(it)) }

    private fun run(script: String) = ui.runOnIdle {
        ui.activity.window.decorView.allViews.filterIsInstance<WebView>().single { it.isShown }.evaluateJavascript(script, null)
    }

    private fun load(url: String) = run("location.href = '$url'")

    @Test fun aWholeWebsiteOpens() {
        val cert = HeldCertificate.Builder().commonName("another name").build()
        keys = listOf(digest(cert))
        start("hns://sample48/start", cert)
        val page = page("?q")
        Log.i("HnsTest", "page=$page")
        assertEquals("https://sample48", page.getString("origin"))
        assertTrue(page.getBoolean("secure"))
        assertEquals(7, page.getInt("image"))
        assertEquals("posted", page.getString("post"))
        assertEquals("hello", page.getString("socket"))
        assertEquals("none", page.getString("worker"))
        assertEquals("none", page.getString("neighbour"))
        assertEquals("none", page.getString("passkey"))
        assertEquals("none", page.getString("wallet"))
        ui.runOnIdle {
            val tab = session.tabs.active
            assertEquals("hns://sample48/?q", tab.url)
            assertEquals("hns://sample48/?q", tab.addressBarText)
            assertEquals(PageConnection.Handshake, pageConnectionFor(tab.url, tab.showsErrorPage, protocolBadgeFor(tab)))
        }
        // DNSLink first, then the key and the addresses. The page itself can ask for nothing.
        val asked = listOf("_dnslink.sample48 16", "sample48 16", "_443._tcp.sample48 52", "sample48 1", "sample48 28")
        assertEquals(asked, questions.toList())
        // A neighbour ends at the proxy and not in system DNS.
        assertEquals(setOf("sample48", "www.sample48"), proxied.toSet())

        run("document.forms[0].submit()")
        expectTitle("form POST")
        assertTrue("$requests", "POST /form q=7" in requests)
        // Reload, a bookmark or history: the same address again, without another question.
        val visits = requests.count { it == "GET /" }
        ui.runOnUiThread { requireNotNull(session.tabs.requestSubmit)(session.tabs.active, "hns://sample48/") }
        page()
        assertEquals(visits + 1, requests.count { it == "GET /" })
        assertEquals(asked, questions.toList())
        // A name that nobody opened takes the ordinary way, not ours.
        run("socket('wss://other48/ws').then(r => document.title = 'other ' + r)")
        expectTitle("other")
        assertEquals(setOf("sample48", "www.sample48"), proxied.toSet())
        // A redirect to plain HTTP gets no answer, and the page says why.
        load("/insecure")
        expectTitle(label(R.string.hns_site_closed_title))
        assertEquals(visits + 1, requests.count { it == "GET /" })
    }

    @Test fun anotherKeyLoadsNothing() {
        keys = listOf(ByteArray(32).toByteString())
        start("hns://sample48/", HeldCertificate.Builder().build())
        expectTitle(label(R.string.hns_site_key_title))
        assertEquals(emptyList<String>(), requests.toList())
        assertFalse(HnsSites.isOpen("sample48"))
    }

    @Test fun aChangedKeyNeedsANewLookAndFindsNoOldData() {
        val first = HeldCertificate.Builder().build()
        keys = listOf(digest(first))
        start("hns://sample48/", first)
        assertEquals("nothing", page().getString("kept"))
        load("/?again")
        assertEquals("cookie storage", page("?again").getString("kept"))
        // Another tab keeps the page of this key.
        ui.runOnUiThread { requireNotNull(session.tabs.requestOpenInNewTab)("https://sample48/?other", false, false) }
        page("?other")
        run("document.title = 'old page'")
        expectTitle("old page")
        ui.runOnUiThread { session.tabs.switchTo(0) }
        page("?again")

        // The same address now has another key, and nothing else says so.
        runCatching { site.shutdown() }
        requests.clear()
        val second = HeldCertificate.Builder().build()
        serve(second)
        load("/?changed")
        expectTitle(label(R.string.hns_site_key_title))
        assertEquals(emptyList<String>(), requests.toList())

        // The page leads to a new look, which shows the new key.
        keys = listOf(digest(second))
        run("document.querySelector('a.btn.p').click()")
        confirm(known = true)
        assertEquals("nothing", page("?changed").getString("kept"))
        // Nothing of the old page is left in memory, and the WebView stores nothing that came with such a certificate.
        for (part in listOf("/?changed", "/img.svg", "/app.js")) assertTrue("$part $requests", "GET $part" in requests)
        ui.runOnUiThread { session.tabs.switchTo(1) }
        page("?other")
    }

    @Test fun aClosedWebsiteIsRefusedInPlace() {
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        // A private tab never gets it, open or not.
        ui.runOnUiThread { requireNotNull(session.tabs.requestOpenInNewTab)("https://sample48/?private", false, true) }
        expectTitle(label(R.string.hns_site_closed_title))
        ui.runOnUiThread { session.tabs.closeTab(session.tabs.tabs.indexOf(session.tabs.active)) }
        page()
        requests.clear()
        proxied.clear()
        ui.runOnUiThread {
            HnsSites.closeAll()
            HnsConfirmed.forget()
        }
        // The page is still there, and a WebSocket is not something the app gets to see beforehand.
        run("socket('wss://sample48/ws').then(r => document.title = 'late ' + r)")
        expectTitle("late none")
        load("/?closed")
        expectTitle(label(R.string.hns_site_closed_title))
        assertEquals(emptyList<String>(), requests.toList())
        assertEquals(listOf("sample48"), proxied.toList())
        ui.runOnIdle { assertEquals("hns://sample48/?closed", session.tabs.active.url) }
    }

    /** As the user does it: an address of their own, in a tab of its own, after everything was closed. */
    private fun openAgain(address: String) = ui.runOnUiThread {
        HnsSites.closeAll()
        requireNotNull(session.tabs.requestOpenInNewTab)(address, false, false)
    }

    private fun expectNoPrompt() {
        for (id in listOf(R.string.hns_lookup, R.string.hns_site_open)) ui.onNodeWithText(label(id)).assertDoesNotExist()
    }

    @Test fun aConfirmedNameOpensWithoutAPrompt() {
        val first = HeldCertificate.Builder().build()
        keys = listOf(digest(first))
        start("hns://sample48/", first)
        page()
        val asked = questions.toList()
        // A tab that is still there after the app was closed looks the name up again by itself.
        ui.runOnUiThread { HnsSites.closeAll() }
        questions.clear()
        load("/?restored")
        page("?restored")
        expectNoPrompt()
        assertEquals(asked, questions.toList())
        openAgain("hns://sample48/?typed")
        page("?typed")
        expectNoPrompt()
        ui.runOnIdle { assertEquals("hns://sample48/?typed", session.tabs.active.addressBarText) }
        // A page can link to it, as to any website.
        ui.runOnUiThread { HnsSites.closeAll() }
        run("location.href = 'hns://sample48/?linked'")
        page("?linked")
        expectNoPrompt()
        // Another name is a new one, also under the same ending.
        openAgain("hns://www.sample48/")
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_lookup)).fetchSemanticsNodes().size == 1 }
        ui.onNodeWithText(label(R.string.common_cancel)).performClick()

        // A resolver that gives another key has the user look at it.
        runCatching { site.shutdown() }
        val second = HeldCertificate.Builder().build()
        serve(second)
        keys = listOf(digest(second))
        openAgain("hns://sample48/?changed")
        confirm(known = true)
        page("?changed")

        // What this device has checked comes from the name's owner. Nothing of the old site is left either way.
        runCatching { site.shutdown() }
        val third = HeldCertificate.Builder().build()
        serve(third)
        keys = listOf(digest(third))
        HnsNode.ask = { answer(it) }
        HnsNode.available = true
        openAgain("hns://sample48/?node")
        assertEquals("nothing", page("?node").getString("kept"))
        expectNoPrompt()
        assertTrue(HnsSites.checkedHere("hns://sample48/"))

        // That answer is the last word. A resolver that still gives the key before it has the user look again.
        runCatching { site.shutdown() }
        serve(second)
        keys = listOf(digest(second))
        HnsNode.available = false
        openAgain("hns://sample48/?older")
        confirm(known = true)
        assertEquals("nothing", page("?older").getString("kept"))
    }

    @Test fun onlyAWebsiteThisDeviceCheckedMayAskForAPermission() {
        val first = HeldCertificate.Builder().build()
        keys = listOf(digest(first))
        val ask = "navigator.geolocation.getCurrentPosition(() => document.title = 'asked ok', e => document.title = 'asked ' + e.code)"
        val refuse = label(R.string.library_permission_prompt_dont_allow)
        start("hns://sample48/", first)
        page()
        // A resolver's word: refused, and the user isn't asked.
        run(ask)
        expectTitle("asked 1")
        ui.onNodeWithText(refuse).assertDoesNotExist()
        HnsNode.ask = { answer(it) }
        HnsNode.available = true
        openAgain("hns://sample48/?node")
        page("?node")
        run(ask)
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(refuse).fetchSemanticsNodes().size == 1 }
        // The prompt takes no tap in its first moments.
        ui.waitUntil(10_000L) { SemanticsProperties.Disabled !in ui.onNodeWithText(refuse).fetchSemanticsNode().config }
        ui.onNodeWithText(refuse).performTouchInput { click() }
        expectTitle("asked 1")

        // What was allowed, to the site or to a frame on it, is not for a resolver's word, and ends with the key.
        val store = SitePermissionStore.get(ui.activity)
        val location = SitePermission.LOCATION.key
        val frame = "https://frame.example"
        val allow = PermissionDecision.ALLOW.stored
        val thisRun = SitePermissionBroker.get(ui.activity).session
        val sample = PermissionScope("https://sample48")
        fun left() = runBlocking { store.all.first() }.filter { "https://sample48" in listOf(it.origin, it.top) || it.origin == frame }
        try {
            runBlocking {
                store.set("https://sample48", location, allow)
                store.set(frame, location, allow, top = "https://sample48")
                store.set(frame, location, allow)
            }
            thisRun.record(sample, SitePermission.CAMERA, PermissionDecision.ALLOW, remembered = false)
            assertEquals(sample, permissionScopeFor("https://sample48/", "https://sample48"))
            HnsNode.available = false
            openAgain("hns://sample48/?resolver")
            confirm(known = true)
            page("?resolver")
            assertEquals(null, permissionScopeFor("https://sample48/", "https://sample48"))
            run(ask)
            expectTitle("asked 1")
            HnsNode.available = true
            openAgain("hns://sample48/?same")
            page("?same")
            assertEquals(3, left().size)
            runCatching { site.shutdown() }
            val second = HeldCertificate.Builder().build()
            serve(second)
            keys = listOf(digest(second))
            openAgain("hns://sample48/?second")
            page("?second")
            assertEquals(listOf(frame), left().map { it.top })
            assertEquals(null, thisRun.decisionFor(sample, SitePermission.CAMERA))
        } finally {
            runBlocking { store.remove(frame, location) }
        }
    }

    @Test fun withTheBetaOffNoNameIsConfirmed() {
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        setBeta(false)
        ui.waitUntil(10_000L) { HnsConfirmed.enabled == false }
        ui.runOnUiThread { HnsSites.closeAll() }
        questions.clear()
        // The page stays as it is, and only the user's own address says why. So too when the app has just
        // started, and a restored tab asks before the setting is read.
        for (known in listOf(false, null)) {
            HnsConfirmed.enabled = known
            load("/?off$known")
            expectTitle(label(R.string.hns_site_closed_title))
            Thread.sleep(1_000)
            ui.waitUntil(10_000L) { ui.runOnUiThread { !session.tabs.active.resolving } }
            for (id in listOf(R.string.hns_beta_off, R.string.hns_lookup)) ui.onNodeWithText(label(id)).assertDoesNotExist()
            ui.runOnIdle { assertEquals("hns://sample48/?off$known", session.tabs.active.url) }
        }
        openAgain("hns://sample48/")
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_beta_off)).fetchSemanticsNodes().size == 1 }
        assertEquals(emptyList<String>(), questions.toList())
    }

    @Test fun aTabThatIsClosedOpensNothing() {
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        questions.clear()
        hold = CountDownLatch(1)
        openAgain("hns://sample48/?gone")
        ui.runOnIdle {
            assertTrue(session.tabs.active.resolving)
            session.tabs.closeTab(session.tabs.tabs.indexOf(session.tabs.active))
        }
        hold?.countDown()
        // The question that was under way, and none of the four after it.
        Thread.sleep(1_500)
        ui.waitForIdle()
        assertTrue("$questions", questions.size <= 1)
        assertFalse(HnsSites.isOpen("sample48"))
        expectNoPrompt()
    }

    @Test fun aLookupEndsWhenTheUserGoesOn() {
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        // To a new name, whose prompt stays as it is.
        hold = CountDownLatch(1)
        openAgain("hns://sample48/?slow")
        ui.runOnIdle { assertTrue(session.tabs.active.resolving) }
        ui.onNode(hasSetTextAction()).performTextReplacement("hns://other48")
        ui.onNode(hasSetTextAction()).performImeAction()
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_lookup)).fetchSemanticsNodes().size == 1 }
        hold?.countDown()
        Thread.sleep(1_500)
        ui.onNodeWithText(label(R.string.hns_lookup)).assertExists()
        ui.runOnIdle { assertFalse(session.tabs.active.resolving) }
        assertFalse(HnsSites.isOpen("sample48"))
        ui.onNodeWithText(label(R.string.common_cancel)).performClick()
        // Or only begins to write the next address: the website opens, and what was written stays.
        hold = CountDownLatch(1)
        openAgain("hns://sample48/?writing")
        ui.onNode(hasSetTextAction()).performTextReplacement("the next one")
        hold?.countDown()
        page("?writing")
        ui.onNode(hasSetTextAction()).assertTextContains("the next one")
        // To the settings, to switch the Beta off. Nothing opens, and the user's own address says why.
        hold = CountDownLatch(1)
        openAgain("hns://sample48/?switched")
        setBeta(false)
        ui.waitUntil(10_000L) { HnsConfirmed.enabled == false }
        hold?.countDown()
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_beta_off)).fetchSemanticsNodes().size == 1 }
        assertFalse(HnsSites.isOpen("sample48"))
    }

    @Test fun aLookupThatFailsOrIsStoppedOpensNothing() {
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        requests.clear()
        trouble = MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE)
        openAgain("hns://sample48/?stopped")
        val tab = ui.runOnIdle { session.tabs.active.also { assertTrue(it.resolving) } }
        ui.runOnUiThread { tab.cancelPendingProbe() }
        ui.waitUntil(10_000L) { ui.runOnUiThread { !tab.resolving } }
        expectNoPrompt()
        // The prompt comes back with the reason, and from there it goes on as the first time.
        trouble = MockResponse().setResponseCode(502)
        openAgain("hns://sample48/?failed")
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(label(R.string.hns_outage)).fetchSemanticsNodes().size == 1 }
        assertEquals(emptyList<String>(), requests.toList())
        trouble = null
        confirm()
        page("?failed")
    }

    @Test fun aKeyThatTheResolverWithdrawsEndsTheVisit() {
        // The site also asks for a client certificate. It gets none, and the user isn't bothered.
        asksForCertificate = true
        val cert = HeldCertificate.Builder().build()
        keys = listOf(digest(cert))
        start("hns://sample48/", cert)
        page()
        keys = listOf(ByteArray(32).toByteString())
        ahead = 120_000
        // The connections it has would still do. Only a new one asks again.
        runCatching { site.shutdown() }
        serve(cert)
        requests.clear()
        load("/?late")
        expectTitle(label(R.string.hns_site_key_title))
        assertFalse(HnsSites.isOpen("sample48"))
        assertEquals(emptyList<String>(), requests.toList())
        assertEquals(listOf("_443._tcp.sample48 52", "sample48 1", "sample48 28"), questions.toList().drop(5))
    }

    private companion object {
        const val PAGE = """<!doctype html><title>loading</title><img id=i src="/img.svg"><form method=post action="/form"><input name=q value=7></form><script src="/app.js"></script>"""
        const val SCRIPT = """
const socket = url => new Promise(done => {
  const s = new WebSocket(url);
  s.onmessage = m => { done(m.data); s.close(); };
  s.onerror = () => done('none');
  setTimeout(() => done('timeout'), 8000);
});
addEventListener('load', async () => {
  const kept = [document.cookie.includes('kept=1') && 'cookie', localStorage.kept && 'storage'].filter(Boolean).join(' ') || 'nothing';
  if (location.search != '?other') {
    document.cookie = 'kept=1; Secure; Path=/; Max-Age=3600';
    localStorage.kept = '1';
  }
  const wallet = window.ethereum
    ? await Promise.race([window.ethereum.request({method: 'eth_chainId'}), new Promise(r => setTimeout(r, 3000, 'timeout'))]).then(c => 'chain ' + c, () => 'none')
    : 'none';
  document.title = 'done' + location.search + ' ' + JSON.stringify({
    kept, wallet,
    origin: location.origin,
    secure: isSecureContext,
    image: document.getElementById('i').naturalWidth,
    passkey: window.PublicKeyCredential
      ? await navigator.credentials.get({publicKey: {challenge: new Uint8Array(16), timeout: 2000}}).then(() => 'some', () => 'none') : 'none',
    post: await fetch('/api', {method: 'POST', body: 'payload'}).then(a => a.text()),
    socket: await socket('wss://sample48/ws'),
    neighbour: await socket('wss://www.sample48/ws'),
    worker: await navigator.serviceWorker.register('/sw.js').then(() => 'some', () => 'none'),
  });
});"""
    }
}
