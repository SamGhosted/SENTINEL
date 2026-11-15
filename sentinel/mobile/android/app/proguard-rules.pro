# JNA and the UniFFI bindings are called reflectively from native code.
-keep class com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }
-keep class org.sentinel.core.ffi.** { *; }
-dontwarn java.awt.**
