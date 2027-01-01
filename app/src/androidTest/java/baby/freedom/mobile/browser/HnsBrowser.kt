package baby.freedom.mobile.browser

import androidx.activity.ComponentActivity
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.SideEffect
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.ui.test.click
import androidx.compose.ui.test.hasSetTextAction
import androidx.compose.ui.test.junit4.v2.createAndroidComposeRule
import androidx.compose.ui.test.onAllNodesWithContentDescription
import androidx.compose.ui.test.onAllNodesWithText
import androidx.compose.ui.test.onNodeWithContentDescription
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performImeAction
import androidx.compose.ui.test.performTextInput
import androidx.compose.ui.test.performTouchInput
import androidx.lifecycle.SavedStateHandle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.test.platform.app.InstrumentationRegistry
import baby.freedom.mobile.R
import baby.freedom.mobile.data.NodeSettings
import baby.freedom.mobile.ui.FreedomTheme
import baby.freedom.swarm.IpfsInfo
import baby.freedom.swarm.NodeInfo
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import okhttp3.Call
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Rule

/** The whole browser screen with a fresh in-memory session, as the Handshake tests use it. */
abstract class HnsBrowser {
    @get:Rule val ui = createAndroidComposeRule<ComponentActivity>()
    protected lateinit var session: TabsSession
    protected val address = "hns://sample"
    protected val tor = mutableStateOf(false)
    protected var starts = 0
    protected fun label(id: Int) = InstrumentationRegistry.getInstrumentation().targetContext.getString(id)

    protected val settings by lazy { NodeSettings.get(InstrumentationRegistry.getInstrumentation().targetContext) }
    private var previousBeta: Boolean? = null
    private var previousResolvers: List<String>? = null

    protected fun savedResolvers() = runBlocking { settings.hnsResolvers.first() }
    protected fun save(urls: List<String>) = runBlocking { settings.editHnsResolvers { urls } }

    protected fun setBeta(enabled: Boolean) = runBlocking {
        if (previousBeta == null) {
            previousBeta = settings.hnsEnabled.first()
            previousResolvers = savedResolvers()
            save(emptyList())
        }
        settings.setHnsEnabled(enabled)
    }

    @After fun restoreBeta() {
        runBlocking {
            previousBeta?.let { settings.setHnsEnabled(it) }
            previousResolvers?.let(::save)
        }
    }

    protected fun show(
        info: IpfsInfo = IpfsInfo(),
        calls: Call.Factory = HnsResolver.client,
        enabled: Boolean = true,
    ) {
        setBeta(enabled)
        ui.setContent {
            val memory = viewModel { TabsSession(HOME_URL, SavedStateHandle()) }
            SideEffect { session = memory }
            CompositionLocalProvider(LocalHnsCalls provides calls) {
                FreedomTheme {
                    BrowserScreen(
                        nodeInfo = NodeInfo(),
                        swarmPeers = remember { mutableStateOf(0L) },
                        ipfsInfo = info,
                        runNodeEnabled = false,
                        onToggleRunNode = {},
                        onEnsureIpfsStarted = { starts++ },
                        onIpfsToggle = {},
                        tor = TorControls(enabled = tor.value),
                    )
                }
            }
        }
        ui.waitForIdle()
        ui.waitUntil(10_000L) { session.ready.isCompleted && session.tabs.requestSubmit != null }
    }

    protected fun enter(privateTab: Boolean = false, value: String = address) {
        val bar = addressBarDescription(privateTab, empty = true)
        ui.waitUntil(10_000L) { ui.onAllNodesWithContentDescription(bar).fetchSemanticsNodes().size == 1 }
        ui.onNodeWithContentDescription(bar).performTouchInput { click() }
        ui.waitUntil(10_000L) { ui.onAllNodes(hasSetTextAction()).fetchSemanticsNodes().size == 1 }
        ui.onNode(hasSetTextAction()).performTextInput(value)
        ui.onNode(hasSetTextAction()).performImeAction()
    }

    protected fun expect(id: Int) {
        val message = label(id)
        ui.waitUntil(10_000L) { ui.onAllNodesWithText(message).fetchSemanticsNodes().isNotEmpty() }
        if (id != R.string.hns_lookup) ui.onNodeWithText(label(R.string.hns_lookup)).assertDoesNotExist()
        ui.runOnIdle { assertEquals(0, starts) }
    }
}
