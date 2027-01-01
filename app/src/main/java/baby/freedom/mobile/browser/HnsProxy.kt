package baby.freedom.mobile.browser

import baby.freedom.mobile.chains.rpc.PinnedHttpTransport
import java.io.Closeable
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Semaphore
import java.util.concurrent.atomic.AtomicLong
import kotlin.concurrent.thread

/**
 * The WebView's way to the websites in [HnsSites]: an HTTP proxy on loopback
 * that opens a tunnel to port 443 of such a site and refuses everything else.
 * TLS stays between the page and the site, so this sees no more than the host.
 *
 * Another app on the phone can find the port. It learns no more than whether a
 * name it guesses is open now, and reaches a public address it could dial itself.
 */
internal class HnsProxy(
    /** Where to connect for a host, or nothing to refuse it. May block. */
    private val addresses: (host: String) -> List<InetAddress>,
    private val connect: (InetAddress) -> Socket = ::dial,
) : Closeable {
    private val server = ServerSocket(0, 16, InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1)))
    private val slots = Semaphore(MAX_TUNNELS)

    /** Both ends of every tunnel, with its host. */
    private val sockets = ConcurrentHashMap<Socket, String>()

    val port: Int get() = server.localPort

    init {
        daemon {
            while (!server.isClosed) {
                val client = try {
                    server.accept()
                } catch (_: IOException) {
                    // Closed, or out of file descriptors for the moment.
                    Thread.sleep(200)
                    continue
                }
                if (slots.tryAcquire()) daemon { serve(client) } else end(client)
            }
        }
    }

    /** Ends the connections to [host]: they were made with records that no longer count. */
    fun drop(host: String) {
        for ((socket, at) in sockets) if (at == host) end(socket)
    }

    override fun close() {
        server.close()
        sockets.keys.forEach(::end)
    }

    private fun end(socket: Socket) {
        runCatching { socket.close() }
    }

    private fun serve(client: Socket) {
        try {
            client.use {
                client.soTimeout = HEADER_TIMEOUT_MS
                // A plain request would show whatever is answered here as the page, so it gets nothing.
                val target = connectTarget(client.getInputStream()) ?: return
                val host = target.removeSuffix(":443").takeIf { it != target }
                val site = host?.let { open(it, client) } ?: return client.getOutputStream().write(REFUSED)
                try {
                    site.use { tunnel(client, site) }
                } finally {
                    sockets.remove(site)
                }
            }
        } catch (_: IOException) {
            // Either end went away.
        } finally {
            sockets.remove(client)
            slots.release()
        }
    }

    private fun open(host: String, client: Socket): Socket? {
        // First of all, so that a [drop] from here on also ends this one.
        sockets[client] = host
        for (address in addresses(host)) {
            if (client.isClosed || server.isClosed) return null
            val site = try {
                connect(address)
            } catch (_: IOException) {
                continue
            }
            sockets[site] = host
            if (!client.isClosed && !server.isClosed) return site
            sockets.remove(site)
            end(site)
        }
        return null
    }

    private fun tunnel(client: Socket, site: Socket) {
        val used = AtomicLong(System.nanoTime())
        client.soTimeout = IDLE_MS
        site.soTimeout = IDLE_MS
        client.getOutputStream().write(ESTABLISHED)
        daemon { copy(site, client, used) }
        // A browser that closes its end wants no more answers.
        copy(client, site, used)
    }

    /** One direction, until its end. Data in the other one keeps the tunnel alive too. */
    private fun copy(from: Socket, to: Socket, used: AtomicLong) {
        val buffer = ByteArray(32 * 1024)
        try {
            while (true) {
                val count = try {
                    from.getInputStream().read(buffer)
                } catch (timeout: SocketTimeoutException) {
                    if (System.nanoTime() - used.get() > IDLE_MS * 1_000_000L) throw timeout
                    continue
                }
                if (count < 0) break
                used.set(System.nanoTime())
                to.getOutputStream().write(buffer, 0, count)
            }
            to.shutdownOutput()
        } catch (_: IOException) {
            end(from)
            end(to)
        }
    }

    internal companion object {
        const val MAX_TUNNELS = 64
        private const val HEADER_TIMEOUT_MS = 10_000
        private const val CONNECT_TIMEOUT_MS = 8_000
        private const val IDLE_MS = 10 * 60 * 1000
        private const val MAX_HEADER_BYTES = 8 * 1024
        private val ESTABLISHED = "HTTP/1.1 200 Connection established\r\n\r\n".toByteArray()
        private val REFUSED = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray()

        internal fun dial(address: InetAddress): Socket = Socket().apply {
            try {
                // [HnsResolver.site] gives no other, but this is where it would matter.
                if (!PinnedHttpTransport.allowed(address, loopbackUrl = false)) throw IOException("Not a public address")
                connect(InetSocketAddress(address, 443), CONNECT_TIMEOUT_MS)
                tcpNoDelay = true
            } catch (e: IOException) {
                close()
                throw e
            }
        }

        private fun daemon(work: () -> Unit) = thread(isDaemon = true, name = "hns-proxy", block = work)

        /** `host:port` of a CONNECT request, or `null` for any other. Reads the whole header. */
        internal fun connectTarget(input: InputStream): String? {
            val header = StringBuilder()
            val started = System.nanoTime()
            while (!header.endsWith("\r\n\r\n")) {
                val next = input.read()
                if (next < 0 || header.length == MAX_HEADER_BYTES) return null
                if (System.nanoTime() - started > HEADER_TIMEOUT_MS * 1_000_000L) return null
                header.append(next.toChar())
            }
            val line = header.substring(0, header.indexOf("\r\n")).split(' ')
            return line.getOrNull(1)?.takeIf { line.size == 3 && line[0] == "CONNECT" && line[2].startsWith("HTTP/1.") }
        }
    }
}
