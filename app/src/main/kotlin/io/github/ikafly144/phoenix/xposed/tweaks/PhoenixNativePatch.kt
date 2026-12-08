package io.github.ikafly144.phoenix.xposed.tweaks

import android.content.pm.ApplicationInfo
import io.github.ikafly144.phoenix.Logger
import io.github.ikafly144.phoenix.xposed.*
import java.io.File

object PhoenixNative {
    @JvmStatic
    external fun nativeInit(
        cacheDir: String,
        cachePath: String,
        targetLib: String,
        elfPath: String?,
        elfOffset: Long,
        elfSize: Long,
    ): Boolean

    @JvmStatic
    external fun nativeStartWatcher(cacheDir: String)

    @JvmStatic
    external fun nativeOnLibraryLoaded(loadedPath: String?): Boolean
}

/**
 * Loads `libphoenix.so` and applies the native patches to Discord's guest library
 * (`libapp.so` on 358207+ or `liblibdiscord_wasm_host.so` on older builds):
 * 1. `2026-11-phoenix-app-access` / `2026-11-phoenix-rollout` (`client_access` evaluator -> `Some(true)`)
 * 2. `is_staff` (`flag_override = Some(STAFF)` -> `true`)
 */
val phoenixNativePatch by tweak {
    if (!loadModuleNativeLibrary(PhoenixConstants.NATIVE_LIB_NAME, modulePath, appInfo, log)) {
        log.e("Unable to load libphoenix.so; native Phoenix patches will not be applied")
        return@tweak
    }

    val cacheDir = File(appInfo.dataDir, PhoenixConstants.CACHE_DIR).apply { ensureDir() }
    val candidates = resolveHostElfCandidates(appInfo, log)
    val modTime = File(modulePath).lastModified()

    var planReady = false
    for (candidate in candidates) {
        val cacheKey =
            "v2_${candidate.libName}_${candidate.sourceFile.lastModified()}_${candidate.sourceFile.length()}_${candidate.offset}_${candidate.size}_$modTime"
        val cacheFile = File(cacheDir, "patch_plan_${cacheKey.hashCode().toUInt().toString(16)}.bin")

        var tempExtracted: File? = null
        try {
            val elfPath: String?
            val elfOffset: Long
            val elfSize: Long

            if (cacheFile.isFile && cacheFile.length() > 0L) {
                // Fast path: cache file already exists, nativeInit will read it directly without touching the ELF.
                elfPath = candidate.takeIf { !it.needsExtraction }?.sourceFile?.absolutePath
                elfOffset = candidate.takeIf { !it.needsExtraction }?.offset ?: 0L
                elfSize = candidate.takeIf { !it.needsExtraction }?.size ?: 0L
            } else if (candidate.needsExtraction) {
                val tmp = File(cacheDir, "tmp_${candidate.libName}")
                if (extractZipEntry(candidate.sourceFile, candidate.zipEntryName!!, tmp, log)) {
                    tempExtracted = tmp
                    elfPath = tmp.absolutePath
                    elfOffset = 0L
                    elfSize = tmp.length()
                } else {
                    elfPath = null
                    elfOffset = 0L
                    elfSize = 0L
                }
            } else {
                elfPath = candidate.sourceFile.absolutePath
                elfOffset = candidate.offset
                elfSize = candidate.size
            }

            if (elfPath == null && !(cacheFile.isFile && cacheFile.length() > 0L)) {
                continue
            }

            val ready = PhoenixNative.nativeInit(
                cacheDir.absolutePath,
                cacheFile.absolutePath,
                candidate.libName,
                elfPath,
                elfOffset,
                elfSize,
            )
            log.i("PhoenixNative init for ${candidate.libName} (planReady=$ready, cache=${cacheFile.name})")
            if (ready) {
                planReady = true
                break
            }
        } finally {
            tempExtracted?.delete()
        }
    }

    if (!planReady) {
        PhoenixNative.nativeStartWatcher(cacheDir.absolutePath)
        log.w("PhoenixNative could not pre-resolve a patch plan; started fallback watcher")
    }

    // Hook library load notifications so we patch immediately when Discord loads the target .so
    // (including OTA-updated libapp.so loaded via System.load / AppLibrary.nativeLoaded).
    hookLibraryLoad(classLoader, log)
}

internal data class HostElfSource(
    val libName: String,
    val sourceFile: File,
    val offset: Long,
    val size: Long,
    val needsExtraction: Boolean,
    val zipEntryName: String? = null,
)

private fun resolveHostElfCandidates(appInfo: ApplicationInfo, log: Logger): List<HostElfSource> {
    val candidates = mutableListOf<HostElfSource>()
    val apks = buildList {
        appInfo.splitSourceDirs?.forEach { add(File(it)) }
        add(File(appInfo.sourceDir))
    }

    for (libName in PhoenixConstants.DISCORD_GUEST_LIBS) {
        appInfo.nativeLibraryDir?.let { dir ->
            val extracted = File(dir, libName)
            if (extracted.isFile && extracted.length() > 0L) {
                log.i("Found extracted $libName at ${extracted.absolutePath}")
                candidates += HostElfSource(
                    libName = libName,
                    sourceFile = extracted,
                    offset = 0L,
                    size = extracted.length(),
                    needsExtraction = false,
                )
            }
        }

        for (abi in supportedTargetAbis()) {
            val entryName = "lib/$abi/$libName"
            for (apk in apks) {
                val loc = runCatching { ZipEntryLocator.locate(apk, entryName) }.getOrNull() ?: continue
                log.i("Found $entryName in ${apk.name} (stored=${loc.isStored}, offset=${loc.dataOffset}, size=${loc.uncompressedSize})")
                candidates += HostElfSource(
                    libName = libName,
                    sourceFile = apk,
                    offset = if (loc.isStored) loc.dataOffset else 0L,
                    size = loc.uncompressedSize,
                    needsExtraction = !loc.isStored,
                    zipEntryName = entryName,
                )
            }
        }
    }

    if (candidates.isEmpty()) {
        log.w("Could not locate any Phoenix guest library (${PhoenixConstants.DISCORD_GUEST_LIBS.joinToString()}) in nativeLibraryDir or APKs")
    }
    return candidates
}

private fun isTargetSoPath(path: String?): Boolean {
    if (path.isNullOrEmpty()) return false
    val basename = path.substringAfterLast('/')
    return basename in PhoenixConstants.DISCORD_GUEST_LIBS
}

private fun hookLibraryLoad(classLoader: ClassLoader, log: Logger) {
    // 1. Discord 358207+ Leyline AppLibrary.nativeLoaded(String path): runs immediately after System.load(path)
    runCatching {
        val appLibClass = classLoader.loadClassOrNull("com.discord.nativeapp.leyline.bridge.AppLibrary")
        val nativeLoaded = appLibClass?.declaredMethods?.firstOrNull {
            it.name == "nativeLoaded" && it.parameterTypes.size == 1 && it.parameterTypes[0] == String::class.java
        }
        if (nativeLoaded != null) {
            nativeLoaded.isAccessible = true
            nativeLoaded.hook {
                before {
                    val loadedPath = args.firstOrNull() as? String
                    if (loadedPath == null || loadedPath.substringAfterLast('/') != "libappmodules.so") {
                        val applied = PhoenixNative.nativeOnLibraryLoaded(loadedPath)
                        log.i("Detected AppLibrary.nativeLoaded($loadedPath) -> nativeOnLibraryLoaded=$applied")
                    }
                }
            }
            log.i("Hooked AppLibrary.nativeLoaded(String)")
        }
    }.onFailure { e ->
        log.w("Unable to hook AppLibrary.nativeLoaded", e)
    }

    // 2. Runtime.load0 / System.load(String path): matches exact basename (never libappmodules.so)
    val onLoadPath = { path: String? ->
        if (isTargetSoPath(path)) {
            val applied = PhoenixNative.nativeOnLibraryLoaded(path)
            log.i("Detected load($path) -> nativeOnLibraryLoaded=$applied")
        }
    }

    val hookedRuntimeLoad = runCatching {
        val methods = Runtime::class.java.declaredMethods.filter {
            it.name == "load0" && it.parameterTypes.size == 2 && it.parameterTypes[1] == String::class.java
        }
        if (methods.isEmpty()) return@runCatching false

        methods.forEach { method ->
            method.isAccessible = true
            method.hook {
                after {
                    onLoadPath(args[1] as? String)
                }
            }
        }
        true
    }.getOrDefault(false)

    if (!hookedRuntimeLoad) {
        runCatching {
            System::class.java.method("load", String::class.java).hook {
                after {
                    onLoadPath(args[0] as? String)
                }
            }
        }.onFailure { e ->
            log.w("Unable to hook System.load", e)
        }
    }

    // 3. Runtime.loadLibrary0 / System.loadLibrary(String libName): matches "app" or "*discord_wasm_host*"
    val onLoadLibrary = { libName: String? ->
        if (libName != null && (libName == "app" || libName.contains("discord_wasm_host"))) {
            val applied = PhoenixNative.nativeOnLibraryLoaded(null)
            log.i("Detected loadLibrary($libName) -> nativeOnLibraryLoaded=$applied")
        }
    }

    val hookedRuntimeLoadLib = runCatching {
        val methods = Runtime::class.java.declaredMethods.filter {
            it.name == "loadLibrary0" && it.parameterTypes.size == 2 && it.parameterTypes[1] == String::class.java
        }
        if (methods.isEmpty()) return@runCatching false

        methods.forEach { method ->
            method.isAccessible = true
            method.hook {
                after {
                    onLoadLibrary(args[1] as? String)
                }
            }
        }
        true
    }.getOrDefault(false)

    if (!hookedRuntimeLoadLib) {
        runCatching {
            System::class.java.method("loadLibrary", String::class.java).hook {
                after {
                    onLoadLibrary(args[0] as? String)
                }
            }
        }.onFailure { e ->
            log.w("Unable to hook System.loadLibrary; relying on native dl_iterate_phdr watcher", e)
        }
    }
}
