package baby.freedom.mobile.node

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.os.Process
import android.util.Log
import kotlin.concurrent.thread

/**
 * Runs the Handshake light node ([Hnsd]) for as long as the `:hns` process
 * lives. Bound-only, like [TorService]: the browser binds it with the first
 * lookup, and lets go of it when it has had no more for a while (`HnsNode`).
 */
class HnsService : Service() {
    private val hnsd by lazy { Hnsd(filesDir.resolve("hns")) { assets.open("hns/${Hnsd.STATE}").use { it.readBytes() } } }

    private val binder = object : IHnsService.Stub() {
        override fun ask(question: ByteArray): ByteArray? = hnsd.ask(question)
    }

    override fun onBind(intent: Intent?): IBinder = binder

    override fun onCreate() {
        super.onCreate()
        thread(name = "hnsd") {
            try {
                hnsd.run()
            } catch (e: Exception) {
                Log.w("HnsService", "the Handshake node could not start", e)
            }
            end()
        }
    }

    override fun onDestroy() {
        super.onDestroy()
        end()
    }

    /**
     * hnsd stops only with its process. Killing it is safe at any time,
     * because it replaces its file by renaming a complete one.
     */
    private fun end() = Process.killProcess(Process.myPid())
}
