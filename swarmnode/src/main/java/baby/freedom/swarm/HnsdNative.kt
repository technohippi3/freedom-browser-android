package baby.freedom.swarm

/**
 * hnsd, the Handshake light node (`libhnsd.so`, scripts/build-hnsd.sh), in
 * this process, bridged by `src/main/cpp/hnsd_jni.c`.
 */
object HnsdNative {
    /** The bridge's file. It is missing in a build without the node. */
    const val LIBRARY = "libfreedom_hnsd.so"

    init {
        System.loadLibrary("freedom_hnsd")
    }

    /**
     * Runs the node with its command line [arguments] on the calling
     * thread, once per process. It returns only if the node couldn't
     * start, and may end the process instead.
     */
    external fun run(arguments: Array<String>): Int
}
