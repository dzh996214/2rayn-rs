package com.v2rayn.rs

import android.app.Activity
import android.net.VpnService
import androidx.activity.result.ActivityResult
import app.tauri.annotation.ActivityCallback
import app.tauri.annotation.Command
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.Plugin

/**
 * Tauri Android plugin that starts / stops the VpnService on behalf of the Rust TUN integration.
 * `start` requests VPN consent via VpnService.prepare when needed; the Rust side waits for the
 * tun fd delivered through VpnBridge.nativeStartTun.
 */
@TauriPlugin
class VpnPlugin(private val ctx: Activity) : Plugin(ctx) {
    @Command
    fun start(invoke: Invoke) {
        try {
            val consent = VpnService.prepare(ctx)
            if (consent != null) {
                startActivityForResult(invoke, consent, "onConsentResult")
            } else {
                V2rayVpnService.start(ctx)
                invoke.resolve()
            }
        } catch (e: Exception) {
            VpnBridge.nativeStartTun(-3)
            invoke.reject("请求 VPN 授权失败: ${e.message}")
        }
    }

    @ActivityCallback
    fun onConsentResult(invoke: Invoke, result: ActivityResult) {
        if (result.resultCode == Activity.RESULT_OK) {
            try {
                V2rayVpnService.start(ctx)
                invoke.resolve()
            } catch (e: Exception) {
                VpnBridge.nativeStartTun(-3)
                invoke.reject("启动 VPN 服务失败: ${e.message}")
            }
        } else {
            VpnBridge.nativeStartTun(-1)
            invoke.reject("用户拒绝 VPN 授权")
        }
    }

    @Command
    fun stop(invoke: Invoke) {
        V2rayVpnService.stop(ctx)
        invoke.resolve()
    }
}
