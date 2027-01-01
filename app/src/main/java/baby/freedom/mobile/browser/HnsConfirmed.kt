package baby.freedom.mobile.browser

import android.content.Context
import android.content.SharedPreferences

/**
 * The Handshake names the user has opened from the prompt ([HnsPrompt]),
 * each with where it led and whose word that was, until the browsing data
 * is cleared. Such a name opens without a prompt from then on.
 */
internal object HnsConfirmed {
    private var saved: SharedPreferences? = null

    /**
     * Whether Handshake (Beta) is on. While it is off no name counts as confirmed. Until the settings are read it is
     * `null`, and a visit that needs to know waits for them.
     */
    @Volatile var enabled: Boolean? = null

    fun init(context: Context) {
        saved = context.applicationContext.getSharedPreferences("hns_confirmed", Context.MODE_PRIVATE)
    }

    fun has(host: String): Boolean = enabled != false && saved?.contains(host) == true

    fun add(host: String, found: HnsResolver.Attested) {
        saved?.edit()?.putString(host, describe(found))?.apply()
    }

    fun forget() {
        saved?.edit()?.clear()?.apply()
    }

    /** Whether [host] may open as [found] says without asking the user again. */
    fun covers(host: String, found: HnsResolver.Attested): Boolean =
        saved?.getString(host, null)?.let { covered(it, found) } == true

    /**
     * What this device checked is the word of the name's owner, who may
     * lead it to other content or change a website's key, as the owner of
     * any domain may. From content to a website, or back, it asks again:
     * each tells others something else about the user. So it does for
     * another IPNS key, which puts somebody else in charge. A resolver's
     * word counts only for what the user saw.
     */
    internal fun covered(confirmed: String, found: HnsResolver.Attested): Boolean {
        val now = describe(found)
        return now == confirmed || found.host == null && lasting(now) == lasting(confirmed)
    }

    /** Who said it, and the destination: `ipfs://<cid>`, `ipns://<key>` or `https://<keys>`. */
    internal fun describe(found: HnsResolver.Attested): String {
        val destination = when (val answer = found.answer) {
            is HnsDnsLink.Answer -> answer.uri
            is HnsSites.Site -> "https://" + answer.keys.map { it.hex() }.sorted().joinToString(",")
        }
        return found.host.orEmpty() + " " + destination
    }

    /** What has to stay as it was confirmed: the kind of the destination, and an IPNS key itself. */
    private fun lasting(described: String) =
        described.substringAfter(' ').let { if (it.startsWith("ipns://")) it else it.substringBefore("://") }

    internal fun resetForTest() {
        saved = null
        enabled = null
    }
}
