# Keep JNI bridge signatures invoked from Rust libverishield_ffi.so
-keep class com.verishield.app.bridge.VeriShieldNativeBridge {
    native <methods>;
}
-keepclassmembers class com.verishield.app.bridge.VeriShieldNativeBridge {
    *;
}
