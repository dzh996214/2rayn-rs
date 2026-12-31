package com.v2rayn.rs

/**
 * Bridge between the Android VpnService and the Rust TUN stack.
 * The native symbol is implemented in src-tauri/src/tun/android.rs
 * (`Java_com_v2rayn_rs_VpnBridge_nativeStartTun`).
 */
object VpnBridge {
    init {
        System.loadLibrary("v2rayn_app_lib")
    }

    /**
     * Hands the established tun file descriptor to Rust. Negative values signal errors:
     * -1 consent denied, -2 establish() returned null, -3 unexpected exception.
     * Returns true when Rust accepted the fd and started the TUN stack.
     */
    @JvmStatic
    external fun nativeStartTun(fd: Int): Boolean
}
