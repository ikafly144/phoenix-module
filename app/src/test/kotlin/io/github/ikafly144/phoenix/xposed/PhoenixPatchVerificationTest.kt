package io.github.ikafly144.phoenix.xposed

import io.github.ikafly144.phoenix.xposed.tweaks.STAFF_SETTINGS_PRELOAD_JS
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class PhoenixPatchVerificationTest {
    @Test
    fun `staff settings preload js contains required hooks`() {
        assertTrue(STAFF_SETTINGS_PRELOAD_JS.contains("isStaffEnv"))
        assertTrue(STAFF_SETTINGS_PRELOAD_JS.contains("DeveloperExperimentStore"))
        assertTrue(STAFF_SETTINGS_PRELOAD_JS.contains("UserStore"))
        assertTrue(STAFF_SETTINGS_PRELOAD_JS.contains("isDeveloper"))
        assertTrue(STAFF_SETTINGS_PRELOAD_JS.contains("__d"))
    }

    @Test
    fun `native phoenix_elf resolver finds anchors and generates hooks for arm64 and x86_64`() {
        val cc = listOf("cc", "gcc", "clang").firstOrNull { cmd ->
            runCatching {
                ProcessBuilder(cmd, "--version").start().waitFor() == 0
            }.getOrDefault(false)
        } ?: return

        val tempDir = Files.createTempDirectory("phoenix-elf-test").toFile()
        try {
            val cppDir = File("src/main/cpp").takeIf { it.isDirectory }
                ?: File("app/src/main/cpp")
            assertTrue(cppDir.isDirectory, "Cannot locate src/main/cpp directory")

            val arm64LslElf = File(tempDir, "mock_arm64_lsl.so").apply {
                writeBytes(buildMockElf64(isArm64 = true, tagOff = 0x8580, valOff = 0x8588, useLsl12 = true))
            }
            val arm64DirectElf = File(tempDir, "mock_arm64_direct.so").apply {
                writeBytes(buildMockElf64(isArm64 = true, tagOff = 0x23d0, valOff = 0x23d8, useLsl12 = false))
            }
            val x86Elf = File(tempDir, "mock_x86_64.so").apply {
                writeBytes(buildMockElf64(isArm64 = false, tagOff = 0x23d0, valOff = 0x23d8, useLsl12 = false))
            }
            val noRelaElf = File(tempDir, "mock_arm64_norela.so").apply {
                writeBytes(buildMockElf64(isArm64 = true, tagOff = 0x23d0, valOff = 0x23d8, useLsl12 = false, includeRela = false))
            }
            val noExpElf = File(tempDir, "mock_arm64_noexp.so").apply {
                writeBytes(buildMockElf64(isArm64 = true, includeExperiment = false))
            }
            val noStaffElf = File(tempDir, "mock_arm64_nostaff.so").apply {
                writeBytes(buildMockElf64(isArm64 = true, includeStaffAnchors = false))
            }

            val harnessC = File(tempDir, "harness.c")
            harnessC.writeText(
                """
                #include <stdio.h>
                #include <stdlib.h>
                #include <string.h>
                #include "phoenix_elf.h"

                static uint8_t *read_all(const char *path, size_t *out_sz) {
                    FILE *fp = fopen(path, "rb");
                    if (!fp) return NULL;
                    fseek(fp, 0, SEEK_END);
                    long sz = ftell(fp);
                    fseek(fp, 0, SEEK_SET);
                    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
                    if (!buf || fread(buf, 1, (size_t)sz, fp) != (size_t)sz) {
                        fclose(fp);
                        free(buf);
                        return NULL;
                    }
                    fclose(fp);
                    *out_sz = (size_t)sz;
                    return buf;
                }

                static int check_full(
                    const char *label,
                    const char *path,
                    uint32_t expected_machine,
                    uint32_t expected_tag,
                    uint32_t expected_val
                ) {
                    size_t sz = 0;
                    uint8_t *buf = read_all(path, &sz);
                    if (!buf) { fprintf(stderr, "cannot read %s\n", path); return 1; }

                    phoenix_patch_plan_t plan;
                    char err[256] = {0};
                    if (phoenix_resolve_elf(buf, sz, &plan, err, sizeof(err)) != 0) {
                        fprintf(stderr, "resolve failed for %s (%s): %s\n", label, path, err);
                        free(buf);
                        return 2;
                    }
                    free(buf);

                    if (plan.magic != PHOENIX_PLAN_MAGIC || plan.version != PHOENIX_PLAN_VERSION || plan.machine != expected_machine) {
                        fprintf(stderr, "%s: bad header magic/version/machine\n", label);
                        return 3;
                    }
                    if (plan.access_va != 0x1100ULL || plan.access_len == 0) {
                        fprintf(stderr, "%s: unexpected access_va=0x%llx len=%u\n", label, (unsigned long long)plan.access_va, plan.access_len);
                        return 4;
                    }
                    if (plan.staff_va != 0x1300ULL || plan.staff_len == 0) {
                        fprintf(stderr, "%s: unexpected staff_va=0x%llx len=%u\n", label, (unsigned long long)plan.staff_va, plan.staff_len);
                        return 5;
                    }
                    if (plan.staff_tag_off != expected_tag || plan.staff_val_off != expected_val) {
                        fprintf(stderr, "%s: unexpected tag/val: 0x%x / 0x%x (expected 0x%x / 0x%x)\n",
                                label, plan.staff_tag_off, plan.staff_val_off, expected_tag, expected_val);
                        return 6;
                    }
                    printf("OK %s machine=%u access=0x%llx(%u) staff=0x%llx(%u) key=0x%llx tag=0x%x val=0x%x\n",
                           label,
                           plan.machine,
                           (unsigned long long)plan.access_va, plan.access_len,
                           (unsigned long long)plan.staff_va, plan.staff_len,
                           (unsigned long long)plan.staff_key,
                           plan.staff_tag_off, plan.staff_val_off);
                    return 0;
                }

                static int check_expect_fail(const char *label, const char *path) {
                    size_t sz = 0;
                    uint8_t *buf = read_all(path, &sz);
                    if (!buf) return 1;
                    phoenix_patch_plan_t plan;
                    char err[256] = {0};
                    int rc = phoenix_resolve_elf(buf, sz, &plan, err, sizeof(err));
                    free(buf);
                    if (rc == 0) {
                        fprintf(stderr, "%s: expected failure but succeeded\n", label);
                        return 7;
                    }
                    printf("OK %s failed_as_expected: %s\n", label, err);
                    return 0;
                }

                static int check_partial_nostaff(const char *label, const char *path) {
                    size_t sz = 0;
                    uint8_t *buf = read_all(path, &sz);
                    if (!buf) return 1;
                    phoenix_patch_plan_t plan;
                    char err[256] = {0};
                    int rc = phoenix_resolve_elf(buf, sz, &plan, err, sizeof(err));
                    free(buf);
                    if (rc != 0) {
                        fprintf(stderr, "%s: expected partial success but failed: %s\n", label, err);
                        return 8;
                    }
                    if (plan.access_va != 0x1100ULL || plan.access_len == 0 || plan.staff_len != 0) {
                        fprintf(stderr, "%s: unexpected partial plan: access=0x%llx(%u) staff_len=%u\n",
                                label, (unsigned long long)plan.access_va, plan.access_len, plan.staff_len);
                        return 9;
                    }
                    printf("OK %s partial access=0x%llx(%u) staff_len=%u\n",
                           label, (unsigned long long)plan.access_va, plan.access_len, plan.staff_len);
                    return 0;
                }

                int main(int argc, char **argv) {
                    if (argc < 7) return 1;
                    if (check_full("arm64_lsl", argv[1], PHOENIX_EM_AARCH64, 0x8580u, 0x8588u) != 0) return 10;
                    if (check_full("arm64_direct", argv[2], PHOENIX_EM_AARCH64, 0x23d0u, 0x23d8u) != 0) return 20;
                    if (check_full("x86_direct", argv[3], PHOENIX_EM_X86_64, 0x23d0u, 0x23d8u) != 0) return 30;
                    if (check_full("arm64_norela", argv[4], PHOENIX_EM_AARCH64, 0x23d0u, 0x23d8u) != 0) return 40;
                    if (check_expect_fail("arm64_noexp", argv[5]) != 0) return 50;
                    if (check_partial_nostaff("arm64_nostaff", argv[6]) != 0) return 60;
                    return 0;
                }
                """.trimIndent()
            )

            val bin = File(tempDir, "harness")
            val compileProc = ProcessBuilder(
                cc,
                "-std=c11",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-O2",
                "-I${cppDir.absolutePath}",
                harnessC.absolutePath,
                File(cppDir, "phoenix_elf.c").absolutePath,
                "-o",
                bin.absolutePath,
            ).redirectErrorStream(true).start()
            val compileOut = compileProc.inputStream.bufferedReader().readText()
            assertEquals(0, compileProc.waitFor(), "C harness compilation failed:\n$compileOut")

            val runProc = ProcessBuilder(
                bin.absolutePath,
                arm64LslElf.absolutePath,
                arm64DirectElf.absolutePath,
                x86Elf.absolutePath,
                noRelaElf.absolutePath,
                noExpElf.absolutePath,
                noStaffElf.absolutePath,
            ).redirectErrorStream(true).start()
            val runOut = runProc.inputStream.bufferedReader().readText()
            assertEquals(0, runProc.waitFor(), "C harness execution failed:\n$runOut")
            assertTrue(runOut.contains("OK arm64_lsl machine=183"))
            assertTrue(runOut.contains("OK arm64_direct machine=183"))
            assertTrue(runOut.contains("OK x86_direct machine=62"))
            assertTrue(runOut.contains("OK arm64_norela machine=183"))
            assertTrue(runOut.contains("OK arm64_noexp failed_as_expected"))
            assertTrue(runOut.contains("OK arm64_nostaff partial"))
        } finally {
            tempDir.deleteRecursively()
        }
    }

    /**
     * Builds a synthetic ELF64 image with `.text`, `.rodata`, optional `.rela.dyn` (APS2), and `.eh_frame_hdr`
     * matching the anchor layout of `libapp.so` / `liblibdiscord_wasm_host.so`:
     * - `0x1000`: read_state
     * - `0x1040`: drop_guard
     * - `0x1100`: access evaluator (references experiment slot `0x3000`)
     * - `0x1200`: dev_analytics_env (references `"LIBDISCORD_DEV_ANALYTICS"` at `0x2040`)
     * - `0x1300`: is_staff (key `0x2080`, calls `0x1000` and `0x1040`, tag `+tagOff`, val `+valOff`)
     * - `0x1400`: devtools_builder (calls `0x1200` then `0x1300`, references `"Show Dev Tools Widget"` at `0x2020`)
     */
    private fun buildMockElf64(
        isArm64: Boolean,
        tagOff: Int = 0x8580,
        valOff: Int = 0x8588,
        useLsl12: Boolean = true,
        includeRela: Boolean = true,
        includeExperiment: Boolean = true,
        includeStaffAnchors: Boolean = true,
    ): ByteArray {
        val buf = ByteArray(0x5000)
        val bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN)

        // ELF64 header
        buf[0] = 0x7f; buf[1] = 'E'.code.toByte(); buf[2] = 'L'.code.toByte(); buf[3] = 'F'.code.toByte()
        buf[4] = 2 // ELFCLASS64
        buf[5] = 1 // ELFDATA2LSB
        buf[6] = 1 // EV_CURRENT
        bb.putShort(16, 3) // ET_DYN
        bb.putShort(18, if (isArm64) 183 else 62) // e_machine
        bb.putInt(20, 1)
        bb.putLong(32, 0x40L) // e_phoff
        bb.putLong(40, 0x4000L) // e_shoff
        bb.putShort(52, 64) // e_ehsize
        bb.putShort(54, 56) // e_phentsize
        bb.putShort(56, 2) // e_phnum
        bb.putShort(58, 64) // e_shentsize
        bb.putShort(60, 6) // e_shnum
        bb.putShort(62, 5) // e_shstrndx

        // PT_LOAD 0: 0x0..0x2000 PF_R | PF_X (.text + headers)
        bb.putInt(0x40, 1) // PT_LOAD
        bb.putInt(0x44, 5) // PF_R | PF_X
        bb.putLong(0x48, 0L) // p_offset
        bb.putLong(0x50, 0L) // p_vaddr
        bb.putLong(0x58, 0L) // p_paddr
        bb.putLong(0x60, 0x2000L) // p_filesz
        bb.putLong(0x68, 0x2000L) // p_memsz
        bb.putLong(0x70, 0x1000L) // p_align

        // PT_LOAD 1: 0x2000..0x4000 PF_R | PF_W (.rodata + slots + relocs)
        bb.putInt(0x78, 1) // PT_LOAD
        bb.putInt(0x7c, 6) // PF_R | PF_W
        bb.putLong(0x80, 0x2000L) // p_offset
        bb.putLong(0x88, 0x2000L) // p_vaddr
        bb.putLong(0x90, 0x2000L) // p_paddr
        bb.putLong(0x98, 0x2000L) // p_filesz
        bb.putLong(0xa0, 0x2000L) // p_memsz
        bb.putLong(0xa8, 0x1000L) // p_align

        // .rodata at 0x2000
        fun putStr(off: Int, s: String) {
            val b = s.encodeToByteArray()
            System.arraycopy(b, 0, buf, off, b.size)
        }
        putStr(0x2000, if (includeExperiment) "2026-11-phoenix-app-access" else "0000-00-unrelated-feature")
        putStr(0x2020, if (includeStaffAnchors) "Show Dev Tools Widget" else "Hide Something Else")
        putStr(0x2040, if (includeStaffAnchors) "LIBDISCORD_OTHER_VAR" else "LIBDISCORD_OTHER_VAR")
        if (includeStaffAnchors) {
            putStr(0x2040, "LIBDISCORD_DEV_ANALYTICS")
        }
        putStr(0x2080, "UserStoreStateKey")

        // Experiment slot at 0x3000: { ptr = 0x2000, len = 26 }
        bb.putLong(0x3000, 0x2000L)
        bb.putLong(0x3008, 26L)

        // .rela.dyn at 0x3100 (APS2 format: 1 relocation at slot 0x3000 -> addend 0x2000)
        val aps2 = if (includeRela) {
            ByteArrayOutputStream().apply {
                write("APS2".encodeToByteArray())
                write(sleb(1)) // count = 1
                write(sleb(0x3000)) // initial roff = 0x3000
                write(sleb(1)) // gs = 1
                write(sleb(1 or 2 or 8)) // fl = GROUPED_BY_INFO | GROUPED_BY_OFFSET_DELTA | HAS_ADDEND
                write(sleb(0)) // god = 0
                write(sleb(if (isArm64) 1027 else 8)) // r_type
                write(sleb(0x2000)) // addend delta = 0x2000
            }.toByteArray().also {
                System.arraycopy(it, 0, buf, 0x3100, it.size)
            }
        } else {
            ByteArray(0)
        }

        // .eh_frame_hdr at 0x3400
        val funcStarts = intArrayOf(0x1000, 0x1040, 0x1100, 0x1200, 0x1300, 0x1400, 0x1500)
        bb.putInt(0x3400, 0x3b031b01)
        bb.putInt(0x3400 + 4, 0)
        bb.putInt(0x3400 + 8, funcStarts.size)
        for ((idx, fs) in funcStarts.withIndex()) {
            bb.putInt(0x3400 + 12 + idx * 8, fs - 0x3400)
            bb.putInt(0x3400 + 16 + idx * 8, 0)
        }

        if (isArm64) {
            fun adrp(pc: Int, target: Int, rd: Int): Int {
                val imm = ((target ushr 12) - (pc ushr 12)) and 0x1fffff
                return 0x90000000.toInt() or ((imm and 3) shl 29) or ((imm ushr 2) shl 5) or rd
            }
            fun addImm12(rn: Int, rd: Int, imm12: Int): Int =
                0x91000000.toInt() or ((imm12 and 0xfff) shl 10) or (rn shl 5) or rd
            fun bl(pc: Int, target: Int): Int =
                0x94000000.toInt() or (((target - pc) shr 2) and 0x03ffffff)

            // 0x1000: read_state; 0x1040: drop
            bb.putInt(0x1000, 0xd65f03c0.toInt())
            bb.putInt(0x1040, 0xd65f03c0.toInt())

            // 0x1100: access evaluator referencing slot 0x3000
            bb.putInt(0x1100, adrp(0x1100, 0x3000, 0))
            bb.putInt(0x1104, addImm12(0, 0, 0))
            bb.putInt(0x1108, 0xd65f03c0.toInt())

            // 0x1200: dev_analytics_env referencing 0x2040 ("LIBDISCORD_DEV_ANALYTICS")
            bb.putInt(0x1200, adrp(0x1200, 0x2040, 0))
            bb.putInt(0x1204, addImm12(0, 0, 0x40))
            bb.putInt(0x1208, 0xd65f03c0.toInt())

            // 0x1300: is_staff (must be >= 88 bytes, here 0x1300..0x1400 = 256 bytes)
            var p = 0x1300
            bb.putInt(p, adrp(p, 0x2080, 1)); p += 4
            bb.putInt(p, addImm12(1, 1, 0x80)); p += 4
            bb.putInt(p, bl(p, 0x1000)); p += 4 // call 1: read_state
            if (useLsl12) {
                val hi = (tagOff ushr 12) and 0xfff
                val tagLo = tagOff and 0xfff
                val valLo = valOff and 0xfff
                bb.putInt(p, 0x91400000.toInt() or (hi shl 10) or (8 shl 5) or 8); p += 4
                bb.putInt(p, 0xb9400000.toInt() or ((tagLo / 4) shl 10) or (8 shl 5) or 9); p += 4
                bb.putInt(p, 0xb9400000.toInt() or ((valLo / 4) shl 10) or (8 shl 5) or 10); p += 4
            } else {
                // Direct ldr w9, [x8, #tagOff] and ldr w10, [x8, #valOff] (<= 0x3ffc, no lsl #12)
                bb.putInt(p, 0xb9400000.toInt() or ((tagOff / 4) shl 10) or (8 shl 5) or 9); p += 4
                bb.putInt(p, 0xb9400000.toInt() or ((valOff / 4) shl 10) or (8 shl 5) or 10); p += 4
            }
            // cmp w9, #0 -> 0x7100013f
            bb.putInt(p, 0x7100001f or (9 shl 5)); p += 4
            // csel w11, w10, wzr, ne -> 0x1a9f114b
            bb.putInt(p, 0x1a9f1000 or (10 shl 5) or 11); p += 4
            bb.putInt(p, bl(p, 0x1040)); p += 4 // call 2: drop
            bb.putInt(p, 0xd65f03c0.toInt())

            // 0x1400: devtools_builder calls 0x1200, then 0x1300, then references 0x2020
            bb.putInt(0x1400, bl(0x1400, 0x1200))
            bb.putInt(0x1404, bl(0x1404, 0x1300))
            bb.putInt(0x1408, adrp(0x1408, 0x2020, 0))
            bb.putInt(0x140c, addImm12(0, 0, 0x20))
            bb.putInt(0x1410, 0xd65f03c0.toInt())
        } else {
            fun putLeaRip(pos: Int, rex: Int, modrm: Int, target: Int): Int {
                buf[pos] = rex.toByte()
                buf[pos + 1] = 0x8d.toByte()
                buf[pos + 2] = modrm.toByte()
                bb.putInt(pos + 3, target - (pos + 7))
                return pos + 7
            }
            fun putCallRel(pos: Int, target: Int): Int {
                buf[pos] = 0xe8.toByte()
                bb.putInt(pos + 1, target - (pos + 5))
                return pos + 5
            }

            buf[0x1000] = 0xc3.toByte()
            buf[0x1040] = 0xc3.toByte()

            // 0x1100: access evaluator referencing slot 0x3000
            var p = putLeaRip(0x1100, 0x48, 0x05, 0x3000)
            buf[p] = 0xc3.toByte()

            // 0x1200: dev_analytics_env referencing 0x2040
            p = putLeaRip(0x1200, 0x48, 0x05, 0x2040)
            buf[p] = 0xc3.toByte()

            // 0x1300: is_staff
            p = 0x1300
            p = putLeaRip(p, 0x48, 0x15, 0x2080) // lea rdx, [rip + KEY] (modrm 0x15 -> reg=2=rdx, rm=5)
            p = putCallRel(p, 0x1000) // call read_state
            // cmp byte ptr [rax + tagOff], 0 -> 80 b8 <tagOff:4> 00
            buf[p++] = 0x80.toByte(); buf[p++] = 0xb8.toByte()
            bb.putInt(p, tagOff); p += 4
            buf[p++] = 0
            // mov esi, dword ptr [rax + valOff] -> 8b b0 <valOff:4>
            buf[p++] = 0x8b.toByte(); buf[p++] = 0xb0.toByte()
            bb.putInt(p, valOff); p += 4
            p = putCallRel(p, 0x1040) // call drop
            while (p < 0x13ff) buf[p++] = 0x90.toByte()
            buf[0x13ff] = 0xc3.toByte()

            // 0x1400: devtools_builder
            p = 0x1400
            p = putCallRel(p, 0x1200)
            p = putCallRel(p, 0x1300)
            p = putLeaRip(p, 0x48, 0x05, 0x2020)
            buf[p] = 0xc3.toByte()
        }

        // .shstrtab at 0x3800
        val shstr = "\u0000.text\u0000.rodata\u0000.rela.dyn\u0000.eh_frame_hdr\u0000.shstrtab\u0000".encodeToByteArray()
        System.arraycopy(shstr, 0, buf, 0x3800, shstr.size)

        fun writeShdr(idx: Int, nameOff: Int, type: Int, addr: Long, off: Long, size: Long) {
            val base = 0x4000 + idx * 64
            bb.putInt(base, nameOff)
            bb.putInt(base + 4, type)
            bb.putLong(base + 16, addr)
            bb.putLong(base + 24, off)
            bb.putLong(base + 32, size)
        }
        writeShdr(0, 0, 0, 0, 0, 0)
        writeShdr(1, 1, 1, 0x1000, 0x1000, 0x600) // .text
        writeShdr(2, 7, 1, 0x2000, 0x2000, 0x200) // .rodata
        if (includeRela) {
            writeShdr(3, 15, 4, 0x3100, 0x3100, aps2.size.toLong()) // .rela.dyn
        } else {
            writeShdr(3, 0, 0, 0, 0, 0)
        }
        writeShdr(4, 25, 1, 0x3400, 0x3400, (12 + funcStarts.size * 8).toLong()) // .eh_frame_hdr
        writeShdr(5, 39, 3, 0x3800, 0x3800, shstr.size.toLong()) // .shstrtab

        return buf
    }

    private fun sleb(value: Long): ByteArray {
        val out = ByteArrayOutputStream()
        var v = value
        var more = true
        while (more) {
            var b = (v and 0x7f).toInt()
            v = v shr 7
            val signBit = (b and 0x40) != 0
            if ((v == 0L && !signBit) || (v == -1L && signBit)) {
                more = false
            } else {
                b = b or 0x80
            }
            out.write(b)
        }
        return out.toByteArray()
    }
}
