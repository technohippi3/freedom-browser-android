package baby.freedom.mobile.node;

/** Cross-process interface to [HnsService], the Handshake light node in the `:hns` process. */
interface IHnsService {
    /**
     * The node's answer to a DNS question, both in wire form, once it has
     * caught up with the chain. Null if it couldn't, or had no answer in time.
     */
    byte[] ask(in byte[] question);
}
