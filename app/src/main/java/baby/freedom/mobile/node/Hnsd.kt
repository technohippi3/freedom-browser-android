package baby.freedom.mobile.node

import android.os.ParcelFileDescriptor
import android.os.SystemClock
import android.system.Os
import baby.freedom.swarm.HnsdNative
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.util.concurrent.TimeUnit

/**
 * hnsd, the Handshake light node, in this process. It follows the chain of
 * block headers, has its peers prove what the chain says about a name, asks
 * that name's own servers, and checks their signatures (DNSSEC) from the
 * chain down.
 *
 * In [dir] it keeps block headers only, never what it was asked. It prints
 * that, to a stdout that Android discards.
 *
 * hnsd listens on two loopback ports. Other apps can reach them too, and
 * one of them could take a port over once hnsd is gone. So a question is
 * passed on only while this process holds both ports itself.
 */
internal class Hnsd(private val dir: File, private val shipped: () -> ByteArray) {
    /** Two free ports: for questions about the chain and hnsd itself, and for those about names. */
    private val ports by lazy {
        // Both are open at once, so that they differ.
        val sockets = List(2) { DatagramSocket(0, LOOPBACK) }
        sockets.map { it.localPort }.also { sockets.forEach(DatagramSocket::close) }
    }

    /** Runs hnsd on this thread, once per process. It returns only if hnsd couldn't start. */
    fun run() {
        dir.mkdirs()
        val state = dir.resolve(STATE)
        newerStart(shipped(), runCatching { state.readBytes() }.getOrNull())?.let(state::writeBytes)
        val options = dir.resolve("unbound.conf").apply { writeText(UNBOUND_OPTIONS) }
        val (chain, names) = ports.map { "127.0.0.1:$it" }
        HnsdNative.run(arrayOf("-n", chain, "-r", names, "-x", dir.path, "-t", "-u", options.path))
    }

    /** The answer to a DNS [question], or null if hnsd can't catch up with the chain or has none in time. */
    fun ask(question: ByteArray): ByteArray? =
        if (caughtUp()) exchange(ports[1], withLongAnswer(question), ANSWER_MS) else null

    /** Waits for the newest blocks. Gives up when none has come for [STALL_MS]. */
    private fun caughtUp(): Boolean {
        var height: String? = null
        var since = SystemClock.elapsedRealtime()
        while (true) {
            // hnsd looks at the age of its newest block only until it has caught up once.
            val age = System.currentTimeMillis() / 1000 - (status("time.tip")?.toLongOrNull() ?: 0)
            if (age < MAX_AGE_S && status("synced") == "true") return true
            val now = status("height.tip")
            if (now != height) {
                height = now
                since = SystemClock.elapsedRealtime()
            }
            if (SystemClock.elapsedRealtime() - since > STALL_MS) return false
            Thread.sleep(POLL_MS)
        }
    }

    /** What hnsd says about itself, or null while it doesn't listen yet. */
    fun status(what: String): String? =
        if (ports.all(::holds)) exchange(ports[0], statusQuestion(what), STATUS_MS)?.let(::statusText) else null

    /** Whether a socket of this process, and so hnsd's, is bound to loopback port [port]. */
    private fun holds(port: Int): Boolean = File("/proc/self/fd").list().orEmpty().any { fd ->
        runCatching {
            ParcelFileDescriptor.fromFd(fd.toInt()).use {
                Os.getsockname(it.fileDescriptor) == InetSocketAddress(LOOPBACK, port)
            }
        }.getOrDefault(false)
    }

    private fun exchange(port: Int, question: ByteArray, timeoutMs: Int): ByteArray? = try {
        DatagramSocket(0, LOOPBACK).use { socket ->
            socket.soTimeout = timeoutMs
            // From here on it takes packets from that port only.
            socket.connect(LOOPBACK, port)
            socket.send(DatagramPacket(question, question.size))
            val answer = DatagramPacket(ByteArray(MAX_ANSWER), MAX_ANSWER)
            socket.receive(answer)
            answer.data.copyOf(answer.length)
        }
    } catch (_: IOException) {
        null
    }

    companion object {
        /** hnsd's own file: a height and the 150 block headers from there. */
        const val STATE = "checkpoint_main.dat"
        private const val STATE_BYTES = 35_441
        private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
        private const val MAX_ANSWER = 4096
        private const val POLL_MS = 200L
        private const val STATUS_MS = 1_000
        private const val ANSWER_MS = 15_000
        private const val STALL_MS = 30_000L
        private val MAX_AGE_S = TimeUnit.DAYS.toSeconds(1)

        /**
         * For a name that doesn't exist, hnsd signs a statement that the
         * whole root zone is empty. Unbound would by default conclude from
         * it that no other name exists either.
         */
        private const val UNBOUND_OPTIONS = "server:\n  aggressive-nsec: no\n"

        /** [shipped], unless hnsd has since [saved] a later part of the chain to start from. */
        internal fun newerStart(shipped: ByteArray, saved: ByteArray?): ByteArray? {
            // Four bytes of network and one of version come before the height. hnsd reads no others.
            fun kind(state: ByteArray) = state.take(5)
            fun height(state: ByteArray) = ByteBuffer.wrap(state).getInt(5)
            return shipped.takeIf {
                saved?.size != STATE_BYTES || kind(saved) != kind(shipped) || height(saved) < height(shipped)
            }
        }

        /** A question about the node itself: class HS (4), type TXT (16). */
        internal fun statusQuestion(what: String): ByteArray = ByteArrayOutputStream().apply {
            write(byteArrayOf(0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0))
            for (label in "$what.chain.hnsd".split('.')) {
                write(label.length)
                write(label.toByteArray())
            }
            write(byteArrayOf(0, 0, 16, 0, 4))
        }.toByteArray()

        /** The only string of the only record: it ends the reply, after its length. */
        internal fun statusText(reply: ByteArray): String? =
            (reply.lastIndex downTo 12).firstOrNull { reply[it].toInt() == reply.lastIndex - it }
                ?.let { String(reply, it + 1, reply.lastIndex - it) }

        /** [question] with room for more than the 512 bytes that a UDP answer has otherwise (EDNS). */
        internal fun withLongAnswer(question: ByteArray): ByteArray =
            (question + byteArrayOf(0, 0, 41, (MAX_ANSWER shr 8).toByte(), MAX_ANSWER.toByte(), 0, 0, 0, 0, 0, 0))
                .also { it[11] = 1 }
    }
}
