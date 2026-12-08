package io.github.ikafly144.phoenix.xposed

object PhoenixConstants {
    const val TARGET_PACKAGE = "com.discord"
    const val CACHE_DIR = "cache/phoenix"
    const val CODE_CACHE_DIR = "code_cache/phoenix"
    const val NATIVE_LIB_NAME = "phoenix"
    const val DISCORD_APP_SO = "libapp.so"
    const val DISCORD_HOST_SO = "liblibdiscord_wasm_host.so"
    val DISCORD_GUEST_LIBS = listOf(DISCORD_APP_SO, DISCORD_HOST_SO)
}
