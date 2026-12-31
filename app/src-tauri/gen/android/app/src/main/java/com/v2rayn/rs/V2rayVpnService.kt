@file:Suppress("DEPRECATION")

package com.v2rayn.rs

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import android.util.Log

/**
 * Android VpnService that establishes a TUN interface (198.18.0.1/30, DNS 198.18.0.2, route
 * 0.0.0.0/0) and hands the fd to the Rust TUN stack. The app itself is excluded from the VPN via
 * addDisallowedApplication so its outbound sockets to the proxy node do not loop into the tunnel.
 */
class V2rayVpnService : VpnService() {
    companion object {
        private const val TAG = "V2rayVpnService"
        private const val CHANNEL_ID = "v2rayn_vpn"
        private const val NOTIFICATION_ID = 1001
        private const val ACTION_START = "com.v2rayn.rs.action.START_VPN"
        private const val ACTION_STOP = "com.v2rayn.rs.action.STOP_VPN"

        fun start(context: Context) {
            val intent = Intent(context, V2rayVpnService::class.java).setAction(ACTION_START)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
        }

        fun stop(context: Context) {
            try {
                context.stopService(Intent(context, V2rayVpnService::class.java).setAction(ACTION_STOP))
            } catch (e: Exception) {
                Log.w(TAG, "stopService failed: ${e.message}")
            }
        }
    }

    private var running = false

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_STOP) {
            stopVpn()
            return START_NOT_STICKY
        }
        return startVpn()
    }

    private fun startVpn(): Int {
        if (running) return START_STICKY
        startForegroundNotification()
        try {
            val builder = Builder()
                .setSession("v2rayN Rust")
                .setMtu(1500)
                .addAddress("198.18.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addDnsServer("198.18.0.2")
            try {
                builder.addDisallowedApplication(packageName)
            } catch (e: Exception) {
                Log.w(TAG, "addDisallowedApplication failed: ${e.message}")
            }
            val pfd: ParcelFileDescriptor? = builder.establish()
            if (pfd == null) {
                Log.e(TAG, "VpnService.establish() returned null (VPN consent missing?)")
                VpnBridge.nativeStartTun(-2)
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            val fd = pfd.detachFd()
            val accepted = VpnBridge.nativeStartTun(fd)
            if (!accepted) {
                Log.e(TAG, "nativeStartTun rejected fd")
                try {
                    ParcelFileDescriptor.adoptFd(fd).close()
                } catch (_: Exception) {
                }
                stopForegroundCompat()
                stopSelf()
                return START_NOT_STICKY
            }
            running = true
            Log.i(TAG, "VPN tunnel established (fd=$fd)")
            return START_STICKY
        } catch (e: Exception) {
            Log.e(TAG, "startVpn failed", e)
            VpnBridge.nativeStartTun(-3)
            stopForegroundCompat()
            stopSelf()
            return START_NOT_STICKY
        }
    }

    private fun stopVpn() {
        running = false
        stopForegroundCompat()
        stopSelf()
    }

    override fun onRevoke() {
        Log.i(TAG, "VPN revoked by system/user")
        stopVpn()
        super.onRevoke()
    }

    override fun onDestroy() {
        running = false
        stopForegroundCompat()
        super.onDestroy()
    }

    private fun startForegroundNotification() {
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            nm.createNotificationChannel(
                NotificationChannel(CHANNEL_ID, "v2rayN VPN", NotificationManager.IMPORTANCE_LOW)
            )
        }
        val launch = packageManager.getLaunchIntentForPackage(packageName)
        val pending = if (launch != null) {
            PendingIntent.getActivity(
                this,
                0,
                launch,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )
        } else {
            null
        }
        val builder = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        builder
            .setContentTitle("v2rayN Rust")
            .setContentText("TUN 模式运行中")
            .setSmallIcon(android.R.drawable.stat_sys_warning)
        if (pending != null) {
            builder.setContentIntent(pending)
        }
        startForeground(NOTIFICATION_ID, builder.build())
    }

    private fun stopForegroundCompat() {
        stopForeground(STOP_FOREGROUND_REMOVE)
    }
}
