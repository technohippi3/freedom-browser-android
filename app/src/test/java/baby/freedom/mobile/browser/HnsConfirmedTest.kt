package baby.freedom.mobile.browser

import java.net.InetAddress
import okhttp3.HttpUrl.Companion.toHttpUrl
import okio.ByteString.Companion.toByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class HnsConfirmedTest {
    private val cid = "bafkreifhanafjxreb27yihhuexfntbbst2xdkva3yc6ai37pmfqaypreb4"
    private val keys = List(2) { n -> ByteArray(32) { n.toByte() }.toByteString() }

    private fun ipfs(content: String, by: String?, ipns: Boolean = false) =
        HnsResolver.Attested(HnsDnsLink.Answer(content, 1, ipns), by)

    private fun site(vararg key: Int, by: String? = "one.example", at: String = "8.8.8.8") = HnsResolver.Attested(
        HnsSites.Site("sample", by?.let { "https://$it/dns-query".toHttpUrl() }, key.map(keys::get).toSet(), listOf(InetAddress.getByName(at)), 1),
        by,
    )

    private fun covered(before: HnsResolver.Attested, now: HnsResolver.Attested) = HnsConfirmed.covered(HnsConfirmed.describe(before), now)

    @Test fun aResolverIsBelievedOnlyForWhatTheUserSaw() {
        val before = ipfs(cid, "one.example")
        assertTrue(covered(before, before))
        assertFalse(covered(before, ipfs(cid.replace('4', '5'), "one.example")))
        assertFalse(covered(before, ipfs(cid, "two.example")))
        assertFalse(covered(before, ipfs(cid, "one.example", ipns = true)))
        assertFalse(covered(before, site(0)))
        // Confirmed on this device's word, and now it is a resolver's.
        assertFalse(covered(ipfs(cid, null), before))
    }

    @Test fun aWebsiteIsItsKeysAndNotItsAddress() {
        assertTrue(covered(site(0, 1), site(1, 0, at = "1.1.1.1")))
        for (other in listOf(site(0), site(1))) assertFalse(covered(site(0, 1), other))
    }

    @Test fun whatThisDeviceCheckedMayChangeButNotItsKind() {
        val page = ipfs(cid, null)
        val key = ipfs("k51qzi5uqu5dg7hrs1jyr49oygapxsw71v7pv43rk8lemejo9h2m3hkzvww8io", null, ipns = true)
        val site = site(1, by = null)
        for (before in listOf(ipfs(cid.replace('4', '5'), "one.example"), ipfs(cid.replace('4', '5'), null))) assertTrue(covered(before, page))
        for (before in listOf(site(0), site(0, by = null))) assertTrue(covered(before, site))
        for (before in listOf(page, key, site)) for (now in listOf(page, key, site)) assertEquals(before == now, covered(before, now))
    }

    @Test fun anotherPublisherIsAskedAbout() {
        val one = "k51qzi5uqu5dg7hrs1jyr49oygapxsw71v7pv43rk8lemejo9h2m3hkzvww8io"
        val two = "k51qzi5uqu5dhjghbwdvbo6mi40htrq6e2z4pwgp15pgv3ho1azvidttzh8yy2"
        for (by in listOf(null, "one.example")) {
            assertTrue(covered(ipfs(one, by, ipns = true), ipfs(one, null, ipns = true)))
            assertFalse(covered(ipfs(one, by, ipns = true), ipfs(two, null, ipns = true)))
        }
    }

    @Test fun nothingIsConfirmedWithoutAStore() {
        HnsConfirmed.add("sample", site(0))
        assertEquals(false to false, HnsConfirmed.has("sample") to HnsConfirmed.covers("sample", site(0, by = null)))
    }
}
