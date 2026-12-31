# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile

# v2rayN Rust: keep JNI bridge, VpnService and the Tauri VPN plugin (called from Rust by name)
-keep class com.v2rayn.rs.VpnBridge { *; }
-keep class com.v2rayn.rs.V2rayVpnService { *; }
-keep class com.v2rayn.rs.VpnPlugin { *; }
