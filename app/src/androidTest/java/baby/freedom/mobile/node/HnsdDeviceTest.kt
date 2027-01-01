package baby.freedom.mobile.node

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import baby.freedom.swarm.HnsdNative
import java.io.File
import kotlin.concurrent.thread
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith

@RunWith(AndroidJUnit4::class)
class HnsdDeviceTest {
    private val app = InstrumentationRegistry.getInstrumentation().targetContext

    /** In the test's own process, where hnsd then stays. It needs no network for this. */
    @Test fun hnsdStartsAtTheShippedHeight() {
        assumeTrue(File(app.applicationInfo.nativeLibraryDir, HnsdNative.LIBRARY).exists())
        val dir = app.cacheDir.resolve("hnsd-test").apply { deleteRecursively() }
        val shipped = app.assets.open("hns/${Hnsd.STATE}").use { it.readBytes() }
        val hnsd = Hnsd(dir) { shipped }
        assertEquals(null, hnsd.status("height.tip"))
        thread(isDaemon = true) { hnsd.run() }
        var height: Int? = null
        for (i in 1..100) {
            height = hnsd.status("height.tip")?.toInt() ?: run { Thread.sleep(100); null }
            if (height != null) break
        }
        assertTrue("$height", height!! >= java.nio.ByteBuffer.wrap(shipped).getInt(5))
        assertEquals(setOf(Hnsd.STATE, "unbound.conf"), dir.list()!!.toSet())
    }
}
