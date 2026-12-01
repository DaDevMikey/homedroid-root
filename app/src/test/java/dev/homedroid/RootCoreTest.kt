package dev.homedroid

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class RootCoreTest {
    @Test
    fun shellEscapeHandlesQuotesAndSpaces() {
        assertEquals("'hello world'", RootCore.shellEscape("hello world"))
        assertEquals("'it'\\''s fine'", RootCore.shellEscape("it's fine"))
    }

    @Test
    fun buildChrootScriptMountsAndExecsChroot() {
        val script = RootCore.buildChrootScript(
            rootfs = "/data/user/0/dev.homedroid/files/alpine",
            workdir = "/root",
            binds = listOf("/dev" to "/dev", "/proc" to "/proc", "/storage/emulated/0" to "/storage/emulated/0"),
            env = mapOf("HOME" to "/root", "PATH" to "/bin"),
            argv = listOf("/bin/sh", "-c", "echo hi"),
        )
        assertTrue(script.contains("/system/bin/chroot"))
        assertTrue(script.contains("mount --bind"))
        assertTrue(script.contains("'HOME=/root'"))
        assertTrue(script.contains("'echo hi'"))
    }

    @Test
    fun batteryChargeNodeDetectionAndHysteresis() {
        val node = RootCore.findChargeNode(listOf("capacity", "batt_slate_mode", "status"))
        assertEquals("batt_slate_mode", node?.name)
        assertEquals("1", node?.disableValue)
        assertEquals("0", node?.enableValue)
        assertNull(RootCore.findChargeNode(listOf("capacity", "status")))

        // Hysteresis between 50% and 60%
        assertTrue(RootCore.shouldDisableCharging(60, 50, 60, currentlyDisabled = false))
        assertTrue(RootCore.shouldDisableCharging(55, 50, 60, currentlyDisabled = true))
        assertFalse(RootCore.shouldDisableCharging(55, 50, 60, currentlyDisabled = false))
        assertFalse(RootCore.shouldDisableCharging(50, 50, 60, currentlyDisabled = true))
    }

    @Test
    fun iptablesRedirectCommandsEnableAndDisable() {
        val on = RootCore.iptablesCommands(8080, 8443, enable = true)
        assertEquals(4, on.size)
        assertTrue(on[0].contains("--dport 80 -j REDIRECT --to-ports 8080"))
        assertTrue(on[2].contains("--dport 443 -j REDIRECT --to-ports 8443"))

        val off = RootCore.iptablesCommands(8080, 8443, enable = false)
        assertEquals(4, off.size)
        assertTrue(off.all { it.contains("iptables -t nat -D ") })
    }

    @Test
    fun blockDeviceParsingFiltersInternalUfsAndSystemMounts() {
        val blkid = """
            /dev/block/sda1: UUID="111" TYPE="ext4"
            /dev/block/sde8: LABEL="userdata" TYPE="f2fs"
            /dev/block/sdf1: LABEL="IMMICH_USB" UUID="222" TYPE="ext4"
            /dev/block/sdg1: LABEL="EXFAT_DISK" TYPE="exfat"
        """.trimIndent()
        val mounts = """
            /dev/block/sda1 /system ext4 ro 0 0
            /dev/block/sde8 /data f2fs rw 0 0
            /dev/block/sdg1 /mnt/homedroid-usb/sdg1 exfat rw 0 0
        """.trimIndent()
        val devs = RootCore.parseBlockDevices(
            blkidOutput = blkid,
            procMounts = mounts,
            removableDisks = setOf("sdf", "sdg"),
            sizesBytes = mapOf("sdf1" to 256_000_000_000L, "sdg1" to 512_000_000_000L),
        )
        assertEquals(2, devs.size)
        assertEquals("/dev/block/sdf1", devs[0].device)
        assertEquals("IMMICH_USB", devs[0].label)
        assertNull(devs[0].mountPoint)
        assertEquals("/dev/block/sdg1", devs[1].device)
        assertEquals("/mnt/homedroid-usb/sdg1", devs[1].mountPoint)

        assertTrue(RootCore.isSafeBlockDevice("/dev/block/sdf1"))
        assertFalse(RootCore.isSafeBlockDevice("/dev/block/sdf1; rm -rf /"))
        assertTrue(RootCore.isSafeMountName("usb_drive-1"))
        assertFalse(RootCore.isSafeMountName("../etc"))
    }

    @Test
    fun kernelConfigDockerCapabilityCheck() {
        val supported = """
            CONFIG_NAMESPACES=y
            CONFIG_CGROUPS=y
            CONFIG_OVERLAY_FS=y
            CONFIG_NET_NS=y
            CONFIG_BRIDGE=y
        """.trimIndent()
        val caps = RootCore.parseKernelConfig(supported)
        assertTrue(caps.supported)
        assertTrue(caps.configAvailable)
        assertTrue(caps.missingRequired.isEmpty())

        val partial = "CONFIG_NAMESPACES=y\n# CONFIG_CGROUPS is not set\n"
        val caps2 = RootCore.parseKernelConfig(partial)
        assertFalse(caps2.supported)
        assertEquals(listOf("CONFIG_CGROUPS", "CONFIG_OVERLAY_FS"), caps2.missingRequired)
    }

    @Test
    fun fullRootScriptAndSystemTuningParsing() {
        val script = RootCore.buildFullRootScript(
            argv = listOf("/data/app/libsshd.so", "-listen", ":8022"),
            workdir = "/data/user/0/dev.homedroid/files/home",
            env = mapOf("HOME" to "/data/user/0/dev.homedroid/files/home", "BAD-KEY" to "ignored"),
        )
        assertTrue(script.contains("export HOME="))
        assertFalse(script.contains("BAD-KEY"))
        assertTrue(script.contains("exec '/data/app/libsshd.so' '-listen' ':8022'"))

        assertEquals(listOf("schedutil", "performance", "powersave"), RootCore.parseGovernors("schedutil performance powersave schedutil"))
        assertTrue(RootCore.isSafeGovernor("performance"))
        assertFalse(RootCore.isSafeGovernor("perf; rm -rf /"))
        assertEquals("Enforcing", RootCore.parseSelinuxMode("Enforcing\n"))
        assertEquals("Permissive", RootCore.parseSelinuxMode("permissive"))
    }
}
