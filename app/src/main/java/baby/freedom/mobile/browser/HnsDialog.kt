package baby.freedom.mobile.browser

import android.os.SystemClock
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import baby.freedom.mobile.R
import baby.freedom.mobile.browser.HnsDnsLink.Problem
import baby.freedom.mobile.data.NodeSettings
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import okhttp3.Call
import okhttp3.HttpUrl

/**
 * A Handshake address the user entered on [tab], while it showed the page of load [generation]. With [found] or
 * [problems], it has been looked up already, as a name that was confirmed before ([HnsConfirmed]).
 */
internal data class HnsVisit(
    val tab: BrowserState,
    val generation: Int,
    val address: HnsDnsLink.Address,
    val found: HnsResolver.Attested? = null,
    val problems: List<Pair<String?, Problem>> = emptyList(),
)

// A test can supply a loopback HTTPS transport for this composition only.
internal val LocalHnsCalls = staticCompositionLocalOf<Call.Factory> { HnsResolver.client }

/** A one-visit opt-in. This dialog never writes back to Settings. */
@Composable
internal fun HnsDialog(
    address: HnsDnsLink.Address,
    allowed: () -> Boolean,
    onDismiss: () -> Unit,
    onSettings: () -> Unit,
    onOpen: (uri: String, found: HnsResolver.Attested) -> Unit,
    found: HnsResolver.Attested? = null,
    problems: List<Pair<String?, Problem>> = emptyList(),
) {
    val context = LocalContext.current
    val settings = remember(context) { NodeSettings.get(context) }
    // Keep claiming explicit hns: input even while off, so it can never fall through to search.
    val enabled by settings.hnsEnabled.collectAsState(initial = null)
    val tor by settings.torEnabled.collectAsState(initial = null)
    val external by settings.externalIpfsGateway.collectAsState(initial = null)
    val saved = settings.hnsResolvers.collectAsState(initial = null).value
    val onDevice = settings.hnsOnDevice.collectAsState(initial = null).value
    if (enabled == null || tor == null || external == null || saved == null || onDevice == null) {
        LifecycleEventEffect(Lifecycle.Event.ON_STOP) { onDismiss() }
        return
    }
    if (enabled != true || tor != false || external != "") {
        val message = if (enabled == false) R.string.hns_beta_off else R.string.hns_unavailable
        LifecycleEventEffect(Lifecycle.Event.ON_STOP) { onDismiss() }
        AlertDialog(
            onDismissRequest = onDismiss,
            text = { Text(stringResource(message)) },
            confirmButton = { TextButton(onClick = onDismiss) { Text(stringResource(R.string.common_close)) } },
            dismissButton = if (enabled == false) ({ SettingsButton(onSettings) }) else null,
        )
        return
    }

    val calls = LocalHnsCalls.current
    val node = onDevice && HnsNode.available
    HnsPrompt(address, { enabled == true && allowed() }, onDismiss, onOpen, saved, onSettings, node, found, problems) { name, servers, clock ->
        HnsResolver.resolve(name, servers, clock, calls)
    }
}

@Composable
private fun SettingsButton(onSettings: () -> Unit) {
    TextButton(onClick = onSettings) { Text(stringResource(R.string.hns_open_settings)) }
}

@Composable
internal fun HnsPrompt(
    address: HnsDnsLink.Address,
    allowed: () -> Boolean,
    onDismiss: () -> Unit,
    onOpen: (uri: String, found: HnsResolver.Attested) -> Unit,
    resolvers: List<String> = emptyList(),
    onSettings: (() -> Unit)? = null,
    node: Boolean = false,
    found: HnsResolver.Attested? = null,
    failed: List<Pair<String?, Problem>> = emptyList(),
    resolve: suspend (String, List<HttpUrl?>, () -> Long) -> HnsResolver.Attested,
) {
    val scope = rememberCoroutineScope()
    fun dismiss() {
        scope.cancel()
        onDismiss()
    }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { dismiss() }
    // Read once per prompt. A preference update must never replace the selected resolvers mid-visit.
    val saved = remember { resolvers }
    var input by remember { mutableStateOf(saved.firstOrNull().orEmpty()) }
    var busy by remember { mutableStateOf(false) }
    var attested by remember { mutableStateOf(found) }
    var problems by remember { mutableStateOf(failed) }
    // The others are a fallback for the first saved one. An address typed for this visit is asked alone.
    val servers = HnsResolver.endpoint(input)?.let { first ->
        if (input == saved.firstOrNull()) saved.mapNotNull(HnsResolver::endpoint) else listOf(first)
    }.orEmpty()
    // Only the user's own tap sends a lookup to a resolver instead, never a failure.
    var onDevice by remember { mutableStateOf(node) }
    val asked = if (onDevice) listOf(null) else servers
    val current = attested
    // The action changes in place. A second tap meant for lookup must not open IPFS.
    val tap = if (current != null) rememberArmedTapGuard(current) else null

    AlertDialog(
        onDismissRequest = ::dismiss,
        title = { Text(stringResource(R.string.hns_title, address.host)) },
        text = {
            if (tap != null) RestartsTapGuardInWindow(tap.guard)
            Column(
                modifier = Modifier.verticalScroll(rememberScrollState()),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                if (current == null) {
                    Text(stringResource(if (onDevice) R.string.hns_node_explain else R.string.hns_explain))
                    if (!onDevice) OutlinedTextField(
                        value = input,
                        onValueChange = {
                            input = it.trim().take(513)
                            problems = emptyList()
                        },
                        modifier = Modifier.fillMaxWidth(),
                        enabled = !busy,
                        singleLine = true,
                        label = { Text(stringResource(R.string.hns_resolver)) },
                        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                        isError = input.isNotEmpty() && servers.isEmpty(),
                    )
                    if (!onDevice && servers.size > 1) {
                        Text(stringResource(R.string.hns_fallback, servers.drop(1).joinToString { it.host }))
                    }
                    for ((host, problem) in problems) {
                        val message = stringResource(problem.messageId(onDevice = host == null))
                        Text(if (host == null || problems.size == 1) message else stringResource(R.string.hns_problem_at, host, message))
                    }
                    if (onDevice) {
                        TextButton(
                            enabled = !busy,
                            onClick = {
                                onDevice = false
                                problems = emptyList()
                            },
                        ) { Text(stringResource(R.string.hns_ask_resolver)) }
                    } else if (saved.isEmpty() && onSettings != null) {
                        Text(stringResource(R.string.hns_no_resolver))
                        SettingsButton(onSettings)
                    }
                } else {
                    when (val answer = current.answer) {
                        is HnsDnsLink.Answer -> {
                            Text(current.host?.let { stringResource(R.string.hns_disclosure, it) } ?: stringResource(R.string.hns_node_disclosure))
                            Text(answer.uri + address.tail)
                            if (answer.ipns) Text(stringResource(R.string.hns_ipns_note))
                        }
                        is HnsSites.Site -> {
                            Text(current.host?.let { stringResource(R.string.hns_site_disclosure, it) } ?: stringResource(R.string.hns_node_site_disclosure))
                            Text(stringResource(R.string.hns_title, address.host + address.tail))
                            Text(stringResource(R.string.hns_site_address, answer.addresses.joinToString { it.hostAddress.orEmpty() }))
                            for (key in answer.keys) Text(stringResource(R.string.hns_site_fingerprint, key.hex()))
                        }
                    }
                    tap?.let { ObscuredTapNotice(it) }
                }
            }
        },
        dismissButton = { TextButton(onClick = ::dismiss) { Text(stringResource(R.string.common_cancel)) } },
        confirmButton = {
            TextButton(
                modifier = if (tap == null) Modifier else Modifier.hnsConfirmationPress(tap),
                enabled = asked.isNotEmpty() && !busy && (tap == null || tap.armed),
                onClick = {
                    if (asked.isEmpty() || busy || current != attested) return@TextButton
                    if (!allowed()) {
                        dismiss()
                        return@TextButton
                    }
                    if (current != null) {
                        if (tap?.guard?.accepts() != true) return@TextButton
                        if (SystemClock.elapsedRealtime() >= current.answer.expiresMs) {
                            attested = null
                            problems = listOf(current.host to Problem.EXPIRED)
                        } else onOpen(current.uriFor(address), current)
                    } else {
                        busy = true
                        problems = emptyList()
                        scope.launch {
                            try {
                                attested = resolve(address.host, asked, SystemClock::elapsedRealtime)
                            } catch (none: HnsResolver.Unanswered) {
                                problems = none.reasons
                            } finally {
                                busy = false
                            }
                        }
                    }
                },
            ) {
                Text(stringResource(when {
                    busy -> R.string.hns_looking_up
                    current?.answer is HnsSites.Site -> R.string.hns_site_open
                    current != null -> R.string.hns_open
                    else -> R.string.hns_lookup
                }))
            }
        },
    )
}

/** A burst aimed at Look up must stop before the new action can arm. */
internal fun Modifier.hnsConfirmationPress(tap: ArmedTapGuard): Modifier =
    restartsTapGuard(tap.guard).protectedPress(tap)

internal fun Problem.messageId(onDevice: Boolean = false) = when (this) {
    Problem.UNAVAILABLE -> if (onDevice) R.string.hns_node_outage else R.string.hns_outage
    Problem.REFUSED -> if (onDevice) R.string.hns_node_outage else R.string.hns_refused
    Problem.INVALID -> if (onDevice) R.string.hns_node_outage else R.string.hns_invalid_reply
    Problem.UNCONFIRMED -> if (onDevice) R.string.hns_node_unsigned else R.string.hns_unconfirmed
    Problem.MISSING -> if (onDevice) R.string.hns_node_missing else R.string.hns_missing
    Problem.UNSUPPORTED -> R.string.hns_unsupported
    Problem.CONFLICT -> R.string.hns_conflict
    Problem.WEBSITE -> R.string.hns_site_unsupported
    Problem.EXPIRED -> R.string.hns_expired
}
