package baby.freedom.mobile.browser

import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.mutableStateOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.SemanticsProperties
import androidx.compose.ui.test.assert
import androidx.compose.ui.test.assertIsNotEnabled
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.hasText
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTextReplacement
import androidx.compose.ui.test.performTouchInput
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.LifecycleRegistry
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import baby.freedom.mobile.R
import baby.freedom.mobile.browser.HnsDnsLink.Problem
import java.net.InetAddress
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.CompletableDeferred
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import okio.Buffer
import okio.ByteString.Companion.decodeBase64
import okio.ByteString.Companion.toByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class HnsDialogTest {
    @get:Rule val ui = createComposeRule()
    private val requests = mutableListOf<String>()
    private val opened = mutableListOf<String>()
    private val cid = "bafkreiafamzsp5bapvbpmqgich7rdidmw4k7qj2p7247e54re6egincuuy"
    private var allowed = true
    private var tail = ""
    private val url = "https://resolver.example/dns-query"

    private fun label(id: Int, vararg values: Any) =
        InstrumentationRegistry.getInstrumentation().targetContext.getString(id, *values)

    private fun text(id: Int) = ui.onNodeWithText(label(id))

    private fun show(answer: suspend () -> HnsDnsLink.Answer) {
        ui.setContent {
            HnsPrompt(HnsDnsLink.Address("docs.example", tail), { allowed }, {}, { uri, _ -> opened.add(uri) }) { name, servers, _ ->
                requests.add("$name " + servers.single())
                HnsResolver.Attested(answer(), servers.single()?.host)
            }
        }
        text(R.string.hns_lookup).assertIsNotEnabled()
        ui.onNode(hasSetTextAction()).performTextInput(url)
        ui.runOnIdle { assertTrue(requests.isEmpty() && opened.isEmpty()) }
        text(R.string.hns_lookup).performClick()
        ui.runOnIdle { assertEquals(listOf("docs.example $url"), requests) }
    }

    private fun confirm(button: Int = R.string.hns_open) {
        ui.waitUntil(timeoutMillis = 10_000L) {
            SemanticsProperties.Disabled !in text(button).fetchSemanticsNode().config
        }
        text(button).performClick()
    }

    @Test fun changingSavedResolverCannotRedirectAnOpenVisit() {
        val saved = mutableStateOf(listOf(url))
        showSaved { saved.value }
        ui.runOnIdle { saved.value = listOf("https://other.example/dns-query") }
        ui.onNode(hasSetTextAction()).assert(hasText(url))
        ui.runOnIdle { assertTrue(requests.isEmpty()) }
        text(R.string.hns_lookup).performClick()
        ui.runOnIdle {
            assertEquals(listOf(url), requests)
            assertTrue(opened.isEmpty())
        }
    }

    private fun showSaved(onSettings: (() -> Unit)? = null, saved: () -> List<String>) {
        ui.setContent {
            HnsPrompt(HnsDnsLink.Address("example"), { true }, {}, { uri, _ -> opened.add(uri) }, saved(), onSettings) { _, servers, _ ->
                requests.addAll(servers.map { it.toString() })
                HnsResolver.Attested(HnsDnsLink.Answer(cid, Long.MAX_VALUE), servers.last()?.host)
            }
        }
    }

    private val two = listOf(url, "https://second.example/dns-query")

    @Test fun theOthersAreNamedBeforehandAndTheOneThatAnsweredAfterwards() {
        showSaved { two }
        ui.onNode(hasSetTextAction()).assert(hasText(url))
        ui.onNodeWithText(label(R.string.hns_fallback, "second.example")).assertExists()
        ui.runOnIdle { assertTrue(requests.isEmpty()) }
        text(R.string.hns_lookup).performClick()
        ui.runOnIdle { assertEquals(two, requests) }
        ui.onNodeWithText(label(R.string.hns_disclosure, "second.example")).assertExists()
    }

    @Test fun anAddressForThisVisitIsAskedAlone() {
        val typed = "https://typed.example/dns-query"
        showSaved { two }
        ui.onNode(hasSetTextAction()).performTextReplacement(typed)
        ui.onNodeWithText("second.example", substring = true).assertDoesNotExist()
        text(R.string.hns_lookup).performClick()
        ui.runOnIdle { assertEquals(listOf(typed), requests) }
    }

    @Test fun eachServerThatFailedIsNamed() {
        ui.setContent {
            HnsPrompt(HnsDnsLink.Address("example"), { true }, {}, { uri, _ -> opened.add(uri) }, two) { _, _, _ ->
                throw HnsResolver.Unanswered(listOf("resolver.example" to Problem.UNAVAILABLE, "second.example" to Problem.REFUSED))
            }
        }
        text(R.string.hns_lookup).performClick()
        ui.onNodeWithText("resolver.example: " + label(R.string.hns_outage)).assertExists()
        ui.onNodeWithText("second.example: " + label(R.string.hns_refused)).assertExists()
        text(R.string.hns_open).assertDoesNotExist()
    }

    @Test fun withNothingSavedTheSettingsAreOneTapAway() {
        var settings = 0
        showSaved({ settings++ }) { emptyList() }
        text(R.string.hns_no_resolver).assertExists()
        text(R.string.hns_lookup).assertIsNotEnabled()
        text(R.string.hns_open_settings).performScrollTo().performClick()
        ui.runOnIdle { assertEquals(1 to 0, settings to requests.size) }
    }

    /** The node on this device is the one server that is `null`. */
    private fun showNode(answer: (HttpUrl?) -> HnsResolver.Attested) = ui.setContent {
        HnsPrompt(HnsDnsLink.Address("example"), { true }, {}, { uri, _ -> opened.add(uri) }, listOf(url), node = true) { _, servers, _ ->
            requests.addAll(servers.map { it.toString() })
            answer(servers.first())
        }
    }

    @Test fun theNodeOnThisDeviceNeedsNoResolver() {
        showNode { HnsResolver.Attested(HnsDnsLink.Answer(cid, Long.MAX_VALUE), it?.host) }
        text(R.string.hns_node_explain).assertExists()
        ui.onNode(hasSetTextAction()).assertDoesNotExist()
        ui.runOnIdle { assertTrue(requests.isEmpty()) }
        text(R.string.hns_lookup).performClick()
        text(R.string.hns_node_disclosure).assertExists()
        confirm()
        ui.runOnIdle { assertEquals(listOf("null") to listOf("ipfs://$cid"), requests to opened) }
    }

    @Test fun onlyATapSendsTheNameToAResolver() {
        showNode { server ->
            if (server == null) throw HnsResolver.Unanswered(listOf(null to Problem.UNAVAILABLE))
            HnsResolver.Attested(HnsDnsLink.Answer(cid, Long.MAX_VALUE), server.host)
        }
        text(R.string.hns_lookup).performClick()
        text(R.string.hns_node_outage).assertExists()
        text(R.string.hns_ask_resolver).performScrollTo().performClick()
        // The saved one is filled in, and not asked yet.
        text(R.string.hns_explain).assertExists()
        text(R.string.hns_node_outage).assertDoesNotExist()
        ui.onNode(hasSetTextAction()).assert(hasText(url))
        ui.runOnIdle { assertEquals(listOf("null"), requests) }
        text(R.string.hns_lookup).performClick()
        ui.onNodeWithText(label(R.string.hns_disclosure, "resolver.example")).assertExists()
        ui.runOnIdle { assertEquals(listOf("null", url), requests) }
    }

    @Test fun requiresSeparateConfirmation() {
        val pending = CompletableDeferred<HnsDnsLink.Answer>()
        show { pending.await() }
        // Pause before handing over the answer. Exercise the real replacement button
        // before its arming delay can elapse on the Compose clock.
        ui.mainClock.autoAdvance = false
        try {
            ui.runOnIdle { pending.complete(HnsDnsLink.Answer(cid, Long.MAX_VALUE)) }
            ui.mainClock.advanceTimeBy(64)
            repeat(3) {
                text(R.string.hns_open).assertIsNotEnabled().performTouchInput { click() }
                ui.mainClock.advanceTimeByFrame()
                ui.runOnIdle { assertTrue(opened.isEmpty()) }
            }
        } finally {
            ui.mainClock.autoAdvance = true
        }
        ui.onNodeWithText("ipfs://$cid").performScrollTo()
        ui.runOnIdle { assertTrue(opened.isEmpty()) }
        confirm()
        ui.runOnIdle { assertEquals(listOf("ipfs://$cid"), opened) }
    }

    @Test fun aWebsiteIsShownWithItsAddressAndKeysBeforeItOpens() {
        val keys = setOf(ByteArray(32) { 1 }.toByteString(), ByteArray(32) { 2 }.toByteString())
        val addresses = listOf("8.8.8.8", "1.1.1.1").map(InetAddress::getByName)
        val site = HnsSites.Site("docs.example", url.toHttpUrl(), keys, addresses, Long.MAX_VALUE)
        val handed = mutableListOf<Pair<String, HnsDnsLink.Destination>>()
        ui.setContent {
            HnsPrompt(HnsDnsLink.Address("docs.example", "/a?b"), { true }, {}, { uri, found -> handed += uri to found.answer }, listOf(url)) { _, servers, _ ->
                HnsResolver.Attested(site, servers.single()?.host)
            }
        }
        text(R.string.hns_lookup).performClick()
        ui.onNodeWithText(label(R.string.hns_site_disclosure, "resolver.example")).assertExists()
        ui.onNodeWithText(label(R.string.hns_site_address, "8.8.8.8, 1.1.1.1")).assertExists()
        for (key in keys) ui.onNodeWithText(label(R.string.hns_site_fingerprint, key.hex())).assertExists()
        text(R.string.hns_open).assertDoesNotExist()
        ui.runOnIdle { assertTrue(handed.isEmpty()) }
        confirm(R.string.hns_site_open)
        ui.runOnIdle { assertEquals(listOf<Pair<String, HnsDnsLink.Destination>>("hns://docs.example/a?b" to site), handed) }
    }

    @Test fun thePathIsShownAndOpenedButNeverLookedUp() {
        tail = "/guide/?page=2#part"
        show { HnsDnsLink.Answer(cid, Long.MAX_VALUE) }
        ui.onNodeWithText("hns://docs.example").assertExists()
        ui.onNodeWithText("ipfs://$cid$tail").assertExists()
        confirm()
        ui.runOnIdle { assertEquals(listOf("ipfs://$cid$tail"), opened) }
    }

    @Test fun changedPolicyPreventsHandoff() {
        show { HnsDnsLink.Answer(cid, Long.MAX_VALUE) }
        ui.runOnIdle { allowed = false }
        confirm()
        ui.runOnIdle { assertTrue(opened.isEmpty()) }
    }

    @Test fun expiredAtConfirmation() {
        show { HnsDnsLink.Answer(cid, 0) }
        confirm()
        text(R.string.hns_expired).assertExists()
        ui.runOnIdle { assertTrue(opened.isEmpty()) }
    }

    @Test fun unavailableIsNotAnInvitationToSearch() {
        show { throw HnsResolver.Unanswered(listOf("resolver.example" to Problem.UNAVAILABLE)) }
        text(R.string.hns_outage).assertExists()
        text(R.string.hns_open).assertDoesNotExist()
        ui.runOnIdle { assertTrue(opened.isEmpty()) }
    }

    @Test fun stopDismissesAndCancelsPendingLookup() {
        val owner = ui.runOnIdle {
            object : LifecycleOwner {
                override val lifecycle = LifecycleRegistry(this)
            }.apply { lifecycle.currentState = Lifecycle.State.RESUMED }
        }
        var dismissed = false
        var cancelled = false
        val pending = CompletableDeferred<HnsDnsLink.Answer>()
        ui.setContent {
            CompositionLocalProvider(LocalLifecycleOwner provides owner) {
                HnsPrompt(HnsDnsLink.Address("example"), { true }, { dismissed = true }, { uri, _ -> opened.add(uri) }) { _, _, _ ->
                    try {
                        HnsResolver.Attested(pending.await(), "resolver.example")
                    } finally {
                        cancelled = true
                    }
                }
            }
        }
        ui.onNode(hasSetTextAction()).performTextInput(url)
        text(R.string.hns_lookup).performClick()
        text(R.string.hns_looking_up).assertIsNotEnabled()
        ui.runOnIdle { owner.lifecycle.currentState = Lifecycle.State.CREATED }
        ui.runOnIdle { assertTrue(dismissed && cancelled && opened.isEmpty()) }
    }

    @Test fun pendingRequestCannotBeRepeated() {
        val pending = CompletableDeferred<HnsDnsLink.Answer>()
        show { pending.await() }
        text(R.string.hns_looking_up).assertIsNotEnabled()
        ui.runOnIdle { assertTrue(opened.isEmpty()) }
        pending.cancel()
    }

    @Test fun repeatedPressesNeedAQuietPeriod() {
        var now = 0L
        val guard = PromptTapGuard { now }
        val tap = ArmedTapGuard(guard)
        var opens = 0
        ui.setContent {
            TextButton(onClick = { opens++ }, modifier = Modifier.hnsConfirmationPress(tap)) {
                Text("ipfs://$cid")
            }
        }
        ui.runOnIdle { guard.onShown() }
        repeat(5) {
            ui.runOnIdle { now += PromptTapGuard.PROTECTION_MS / 2 }
            ui.onNodeWithText("ipfs://$cid").performTouchInput { click() }
            ui.runOnIdle { assertEquals(0, opens) }
        }
        ui.runOnIdle { now += PromptTapGuard.PROTECTION_MS }
        ui.onNodeWithText("ipfs://$cid").performTouchInput { click() }
        ui.runOnIdle { assertEquals(1, opens) }
    }

    /** Private hnsd regtest replies replayed over loopback TLS. Only this test client trusts the ephemeral issuer. */
    @Test fun wireRepliesReachTheContentPromptOnlyAfterLookup() {
        val host = "127.0.0.1"
        val cert = HeldCertificate.Builder().addSubjectAlternativeName(host).build()
        val serverTls = HandshakeCertificates.Builder().heldCertificate(cert).build()
        val clientTls = HandshakeCertificates.Builder().addTrustedCertificate(cert.certificate).build()
        val calls = OkHttpClient.Builder()
            .sslSocketFactory(clientTls.sslSocketFactory(), clientTls.trustManager)
            .callTimeout(8, TimeUnit.SECONDS)
            .build()
        val owners = listOf("_dnslink.hnsdemo", "hnsdemo")
        MockWebServer().use { server ->
            server.useHttps(serverTls.sslSocketFactory(), false)
            server.start(InetAddress.getByName(host), 0)
            // The DNSSEC child published the link at _dnslink.hnsdemo and an unrelated TXT
            // at hnsdemo. These are complete recursive replies to the two GET payloads.
            val replies = listOf(
                "AACBoAABAAEAAAAACF9kbnNsaW5rB2huc2RlbW8AABAAAcAMABAAAQAAAFoASklkbnNsaW5rPS9pcGZz" +
                    "L2JhZmtyZWlhZmFtenNwNWJhcHZicG1xZ2ljaDdyZGlkbXc0azdxajJwNzI0N2U1NHJlNmVnaW5jdXV5",
                "AACBoAABAAEAAAAAB2huc2RlbW8AABAAAcAMABAAAQAAAFoAEhFmaXh0dXJlPWRlbGVnYXRlZA==",
            )
            for (reply in replies) {
                val body = Buffer().write(requireNotNull(reply.decodeBase64()))
                server.enqueue(MockResponse().setHeader("Content-Type", "application/dns-message").setBody(body))
            }
            ui.setContent {
                HnsPrompt(HnsDnsLink.Address("hnsdemo"), { true }, {}, { uri, _ -> opened.add(uri) }) { name, servers, clock ->
                    HnsResolver.resolve(name, servers, clock, calls)
                }
            }
            ui.onNode(hasSetTextAction()).performTextInput("https://$host:" + server.port + "/dns-query")
            ui.waitForIdle()
            assertEquals(0, server.requestCount)
            text(R.string.hns_lookup).performClick()
            ui.waitUntil(timeoutMillis = 15_000L) {
                ui.onAllNodesWithText("ipfs://$cid").fetchSemanticsNodes().size == 1
            }
            assertEquals(2, server.requestCount)
            for (owner in owners) {
                val req = requireNotNull(server.takeRequest(1, TimeUnit.SECONDS))
                val wire = HnsDnsLink.query(owner).toByteString().base64Url().trimEnd('=')
                assertEquals("GET", req.method)
                assertEquals("/dns-query?dns=$wire", req.path)
                assertEquals("application/dns-message", req.getHeader("Accept"))
                assertEquals("identity", req.getHeader("Accept-Encoding"))
                assertEquals(null, req.getHeader("Cookie"))
            }
            ui.runOnIdle { assertTrue(opened.isEmpty()) }
            confirm()
            ui.runOnIdle { assertEquals(listOf("ipfs://$cid"), opened) }
        }
    }
}
