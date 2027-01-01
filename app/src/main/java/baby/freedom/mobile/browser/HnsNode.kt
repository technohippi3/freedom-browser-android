package baby.freedom.mobile.browser

import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.content.ServiceConnection
import android.os.Handler
import android.os.IBinder
import android.os.Looper
import android.os.RemoteException
import baby.freedom.mobile.browser.HnsDnsLink.Failure
import baby.freedom.mobile.browser.HnsDnsLink.Problem
import baby.freedom.mobile.node.HnsService
import baby.freedom.mobile.node.IHnsService
import baby.freedom.swarm.HnsdNative
import java.io.File
import java.util.concurrent.TimeUnit
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull

/**
 * The Handshake light node on this device ([HnsService]), as the browser
 * uses it. A question starts it. It stops when there has been none for
 * [IDLE_MS], and with [stop].
 */
internal object HnsNode {
    private class Link : ServiceConnection {
        val service = MutableStateFlow<IHnsService?>(null)

        override fun onServiceConnected(name: ComponentName?, binder: IBinder?) {
            service.value = IHnsService.Stub.asInterface(binder)
        }

        // The binding starts the process again.
        override fun onServiceDisconnected(name: ComponentName?) {
            service.value = null
        }
    }

    private var app: Context? = null
    private var link: Link? = null
    private val main by lazy { Handler(Looper.getMainLooper()) }
    private val idle = Runnable { stop() }

    /** Whether this build has the node ([HnsdNative.LIBRARY]). */
    @Volatile var available = false
        internal set

    // Swapped in tests.
    internal var ask: suspend (question: ByteArray) -> ByteArray = ::askService

    fun init(context: Context) {
        if (app != null) return
        app = context.applicationContext
        available = File(context.applicationInfo.nativeLibraryDir, HnsdNative.LIBRARY).exists()
    }

    private suspend fun askService(question: ByteArray): ByteArray = withContext(Dispatchers.IO) {
        main.removeCallbacks(idle)
        try {
            val service = withTimeoutOrNull(START_MS) { bound()?.service?.filterNotNull()?.first() }
            val answer = try {
                service?.ask(question)
            } catch (_: RemoteException) {
                null
            }
            // Nobody waits for this answer any more, but a later question can be on its way already.
            ensureActive()
            // Its connections can be those of a network that the phone has left. Then the next question starts it afresh.
            if (answer == null || answer.size < 4 || answer[3].toInt() and 15 == SERVFAIL) stop()
            answer ?: throw Failure(Problem.UNAVAILABLE)
        } finally {
            main.postDelayed(idle, IDLE_MS)
        }
    }

    @Synchronized
    private fun bound(): Link? {
        link?.let { return it }
        val context = app?.takeIf { available } ?: return null
        val new = Link()
        link = new
        if (!context.bindService(Intent(context, HnsService::class.java), new, Context.BIND_AUTO_CREATE)) stop()
        return link
    }

    /** Without its only client the service is destroyed, and its process ends. */
    @Synchronized
    fun stop() {
        link?.let { app?.unbindService(it) }
        link = null
    }

    private const val START_MS = 10_000L
    private val IDLE_MS = TimeUnit.MINUTES.toMillis(5)

    /** A DNS reply's code for "could not find out". */
    private const val SERVFAIL = 2

    internal fun resetForTest() {
        available = false
        ask = ::askService
    }
}
