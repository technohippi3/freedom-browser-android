package baby.freedom.mobile.browser

import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.Collections
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class HnsProxyTest {
    private val loopback = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))
    private val down = InetAddress.getByName("8.8.4.4")
    private val up = InetAddress.getByName("8.8.8.8")
    private val asked = Collections.synchronizedList(mutableListOf<String>())
    private val dialled = Collections.synchronizedList(mutableListOf<InetAddress>())

    /** A proxy that knows `sample` only, whose site sends back what it gets. */
    private fun run(check: (HnsProxy) -> Unit) = ServerSocket(0, 50, loopback).use { site ->
        thread(isDaemon = true) {
            runCatching {
                while (true) site.accept().let { s ->
                    thread(isDaemon = true) { runCatching { s.use { it.getInputStream().copyTo(it.getOutputStream()) } } }
                }
            }
        }
        HnsProxy(
            addresses = { asked += it; if (it == "sample") listOf(down, up) else emptyList() },
            connect = { dialled += it; if (it == up) Socket(loopback, site.localPort) else throw IOException("down") },
        ).use(check)
    }

    private fun HnsProxy.send(request: String) = Socket(loopback, port).apply {
        soTimeout = 5_000
        getOutputStream().write(request.toByteArray())
    }

    private fun Socket.line(): String = buildString {
        while (!endsWith("\r\n\r\n")) append(getInputStream().read().also { check(it >= 0) { "closed after: $this" } }.toChar())
    }.substringBefore("\r\n")

    @Test fun aConfirmedHostGetsATunnelToTheFirstAddressThatAnswers() = run { proxy ->
        proxy.send("CONNECT sample:443 HTTP/1.1\r\nHost: sample:443\r\n\r\n").use { client ->
            assertEquals("HTTP/1.1 200 Connection established", client.line())
            assertEquals(listOf(down, up), dialled)
            for (text in listOf("hello", "again")) {
                client.getOutputStream().write(text.toByteArray())
                assertEquals(text, String(ByteArray(5).also { client.getInputStream().readNBytes(it, 0, 5) }))
            }
        }
    }

    @Test fun everythingElseIsRefused() = run { proxy ->
        for (target in listOf("www.sample:443", "sample:80", "sample:8443", "sample", "sample.:443", "abcdefghij.onion:443", "127.0.0.1:443")) {
            proxy.send("CONNECT $target HTTP/1.1\r\n\r\n").use { client ->
                assertEquals(target, "HTTP/1.1 403 Forbidden", client.line())
            }
        }
        assertEquals(emptyList<InetAddress>(), dialled)
        // What is answered to one of these would be shown as the page, so nothing is.
        for (plain in listOf("GET http://sample/ HTTP/1.1\r\n\r\n", "POST /x HTTP/1.1\r\n\r\n", "\r\n\r\n", "CONNECT sample:443\r\n\r\n")) {
            proxy.send(plain).use { client -> assertEquals(plain, -1, client.getInputStream().read()) }
        }
        assertTrue(asked.none { it == "sample" })
    }

    @Test fun onlyPublicAddressesAreDialled() {
        for (ip in listOf("127.0.0.1", "192.168.1.1", "100.64.0.1", "::1", "fd00::1")) {
            val refused = assertThrows(ip, IOException::class.java) { HnsProxy.dial(InetAddress.getByName(ip)) }
            assertEquals(ip, "Not a public address", refused.message)
        }
    }

    @Test fun aHostDroppedMeanwhileIsDialledNoFurther() {
        lateinit var proxy: HnsProxy
        proxy = HnsProxy({ listOf(down, up) }) { address ->
            dialled += address
            proxy.drop("sample")
            throw IOException("down")
        }
        proxy.use {
            it.send("CONNECT sample:443 HTTP/1.1\r\n\r\n").use { client ->
                assertEquals(-1, runCatching { client.getInputStream().read() }.getOrDefault(-1))
            }
            assertEquals(listOf(down), dialled)
        }
    }

    @Test fun aDroppedHostLosesItsConnections() = run { proxy ->
        proxy.send("CONNECT sample:443 HTTP/1.1\r\n\r\n").use { client ->
            client.line()
            proxy.drop("other")
            client.getOutputStream().write(1)
            assertEquals(1, client.getInputStream().read())
            proxy.drop("sample")
            assertEquals(-1, runCatching { client.getInputStream().read() }.getOrDefault(-1))
        }
    }

    @Test fun theHeaderIsBounded() {
        fun target(header: String) = HnsProxy.connectTarget(header.byteInputStream())
        assertEquals("sample:443", target("CONNECT sample:443 HTTP/1.1\r\nA: b\r\n\r\nrest"))
        assertNull(target("CONNECT sample:443 HTTP/1.1\r\nA: b\r\n"))
        assertNull(target("CONNECT sample:443 HTTP/1.1\r\nA: " + "b".repeat(9000) + "\r\n\r\n"))
    }
}
