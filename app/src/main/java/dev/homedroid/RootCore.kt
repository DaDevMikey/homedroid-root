package dev.homedroid

import org.json.JSONArray
import org.json.JSONObject

/**
 * Pure, Android-free logic for root capabilities:
 * - Native chroot command & bind-mount script generation
 * - Sysfs battery charging control & hysteresis thresholds
 * - iptables NAT port redirection (80/443 -> unprivileged ports)
 * - Direct block device (/dev/block/sd*) parsing & mount validation
 * - Kernel config (/proc/config.gz) Docker capability detection
 */
object RootCore {

    /** POSIX single-quote shell escaping. */
    fun shellEscape(s: String): String = "'" + s.replace("'", "'\\''") + "'"

    /**
     * Builds a shell script (executed under `su -c`) to run a host daemon or command
     * with full UID 0 privileges in [workdir] with [env].
     */
    fun buildFullRootScript(
        argv: List<String>,
        workdir: String,
        env: Map<String, String> = emptyMap(),
    ): String = buildString {
        append("cd ").append(shellEscape(workdir)).append(" || true\n")
        for ((k, v) in env) {
            if (k.all { it.isLetterOrDigit() || it == '_' }) {
                append("export ").append(k).append('=').append(shellEscape(v)).append('\n')
            }
        }
        append("exec")
        for (arg in argv) {
            append(' ').append(shellEscape(arg))
        }
        append('\n')
    }

    /**
     * Builds a shell script (executed under `su -c`) that idempotently bind-mounts
     * host filesystems into [rootfs] and execs [argv] via `/system/bin/chroot`.
     */
    fun buildChrootScript(
        rootfs: String,
        workdir: String,
        binds: List<Pair<String, String>>,
        env: Map<String, String>,
        argv: List<String>,
        chrootBin: String = "/system/bin/chroot",
    ): String = buildString {
        val rf = shellEscape(rootfs)
        append("set -e\n")
        append("ROOTFS=").append(rf).append('\n')
        append("ensure_bind() {\n")
        append("  src=\"\$1\"; dst=\"\$ROOTFS\$2\"\n")
        append("  if [ -d \"\$src\" ]; then\n")
        append("    mkdir -p \"\$dst\"\n")
        append("  elif [ -e \"\$src\" ]; then\n")
        append("    mkdir -p \"\$(dirname \"\$dst\")\"; [ -e \"\$dst\" ] || : > \"\$dst\"\n")
        append("  else\n")
        append("    return 0\n")
        append("  fi\n")
        append("  if ! grep -qF \" \$dst \" /proc/mounts 2>/dev/null; then\n")
        append("    mount --bind \"\$src\" \"\$dst\"\n")
        append("  fi\n")
        append("}\n")

        for ((src, dst) in binds) {
            append("ensure_bind ").append(shellEscape(src)).append(' ').append(shellEscape(dst)).append('\n')
        }
        append("mkdir -p \"\$ROOTFS/tmp\" \"\$ROOTFS/run\" \"\$ROOTFS/dev/shm\"\n")
        append("chmod 1777 \"\$ROOTFS/tmp\" \"\$ROOTFS/dev/shm\" 2>/dev/null || true\n")

        val innerCmd = buildString {
            append("cd ").append(shellEscape(workdir)).append(" && exec \"\$@\"")
        }
        append("exec ").append(shellEscape(chrootBin)).append(' ').append(rf)
        append(" /usr/bin/env -i")
        for ((k, v) in env) {
            append(' ').append(shellEscape("$k=$v"))
        }
        append(" /bin/sh -c ").append(shellEscape(innerCmd)).append(" sh")
        for (arg in argv) {
            append(' ').append(shellEscape(arg))
        }
        append('\n')
    }

    /** Builds a shell script to cleanly unmount any bind mounts inside [rootfs]. */
    fun buildUnmountScript(rootfs: String): String = buildString {
        val rf = shellEscape(rootfs)
        append("ROOTFS=").append(rf).append('\n')
        append("grep -F \" \$ROOTFS/\" /proc/mounts 2>/dev/null | awk '{print \$2}' | sort -r | while read -r m; do\n")
        append("  umount \"\$m\" 2>/dev/null || umount -l \"\$m\" 2>/dev/null || true\n")
        append("done\n")
    }

    // ---- Battery & 24/7 Server Power ----------------------------------------------------------

    data class BatteryNode(val path: String, val name: String, val disableValue: String, val enableValue: String)

    val KNOWN_CHARGE_NODES = listOf(
        BatteryNode("/sys/class/power_supply/battery/batt_slate_mode", "batt_slate_mode", "1", "0"),
        BatteryNode("/sys/class/power_supply/battery/store_mode", "store_mode", "1", "0"),
        BatteryNode("/sys/class/power_supply/battery/pass_through", "pass_through", "1", "0"),
        BatteryNode("/sys/class/power_supply/battery/input_suspend", "input_suspend", "1", "0"),
        BatteryNode("/sys/class/power_supply/battery/charging_enabled", "charging_enabled", "0", "1"),
    )

    fun findChargeNode(availableFiles: Collection<String>): BatteryNode? {
        val set = availableFiles.toSet()
        return KNOWN_CHARGE_NODES.firstOrNull { it.name in set || it.path in set }
    }

    /**
     * Hysteresis decision for 24/7 server power:
     * - Returns true if charging should be disabled (bypass/slate mode ON)
     * - Returns false if charging should be enabled
     */
    fun shouldDisableCharging(
        capacity: Int,
        minPct: Int,
        maxPct: Int,
        currentlyDisabled: Boolean,
    ): Boolean {
        val (lo, hi) = normalizeThresholds(minPct, maxPct)
        return when {
            capacity >= hi -> true
            capacity <= lo -> false
            else -> currentlyDisabled
        }
    }

    fun normalizeThresholds(minPct: Int, maxPct: Int): Pair<Int, Int> {
        val lo = minPct.coerceIn(10, 95)
        val hi = maxPct.coerceIn(lo + 1, 100)
        return lo to hi
    }

    // ---- Privileged Ports (iptables NAT) ----------------------------------------------------

    /**
     * Generates `iptables -t nat` commands to redirect ports 80/443 to Homedroid's unprivileged ports.
     * Uses `-C` before `-A` so rules are never duplicated.
     */
    fun iptablesCommands(httpTargetPort: Int, httpsTargetPort: Int, enable: Boolean): List<String> {
        val rules = listOf(
            "PREROUTING -p tcp --dport 80 -j REDIRECT --to-ports $httpTargetPort",
            "OUTPUT -p tcp --dport 80 -j REDIRECT --to-ports $httpTargetPort",
            "PREROUTING -p tcp --dport 443 -j REDIRECT --to-ports $httpsTargetPort",
            "OUTPUT -p tcp --dport 443 -j REDIRECT --to-ports $httpsTargetPort",
        )
        return if (enable) {
            rules.map { r -> "iptables -t nat -C $r 2>/dev/null || iptables -t nat -A $r" }
        } else {
            rules.map { r -> "iptables -t nat -D $r 2>/dev/null || true" }
        }
    }

    // ---- Direct Block Storage (/dev/block/sd*) ----------------------------------------------

    data class BlockDevice(
        val device: String,
        val name: String,
        val fsType: String,
        val label: String,
        val mountPoint: String?,
        val sizeBytes: Long,
        val removable: Boolean,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("device", device)
            .put("name", name)
            .put("fsType", fsType)
            .put("label", label)
            .put("mountPoint", mountPoint ?: JSONObject.NULL)
            .put("sizeBytes", sizeBytes)
            .put("removable", removable)
    }

    private val SAFE_DEV_REGEX = Regex("^/dev/block/sd[a-z][0-9]*$")
    private val SAFE_MOUNT_NAME = Regex("^[A-Za-z0-9._-]{1,64}$")
    private val SYSTEM_MOUNT_PREFIXES = listOf(
        "/", "/system", "/vendor", "/product", "/system_ext", "/apex", "/data", "/metadata", "/odm", "/mnt/vendor",
    )

    fun isSafeBlockDevice(dev: String): Boolean = SAFE_DEV_REGEX.matches(dev)

    fun isSafeMountName(name: String): Boolean = SAFE_MOUNT_NAME.matches(name) && name != "." && name != ".."

    /**
     * Parses `blkid` lines + `/proc/mounts` + removable flags into user-mountable external partitions.
     * Filters out internal Android UFS system partitions.
     */
    fun parseBlockDevices(
        blkidOutput: String,
        procMounts: String,
        removableDisks: Set<String> = emptySet(),
        sizesBytes: Map<String, Long> = emptyMap(),
    ): List<BlockDevice> {
        val mountedByDev = mutableMapOf<String, String>()
        for (line in procMounts.lineSequence()) {
            val parts = line.trim().split(Regex("\\s+"))
            if (parts.size >= 2 && parts[0].startsWith("/dev/block/")) {
                mountedByDev[parts[0]] = parts[1]
            }
        }
        val result = mutableListOf<BlockDevice>()
        val typeRe = Regex("""TYPE="([^"]+)"""")
        val labelRe = Regex("""LABEL="([^"]+)"""")
        for (line in blkidOutput.lineSequence()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty()) continue
            val dev = trimmed.substringBefore(':').trim()
            if (!SAFE_DEV_REGEX.matches(dev)) continue
            val name = dev.removePrefix("/dev/block/")
            val disk = name.trimEnd { it.isDigit() }
            val mp = mountedByDev[dev]
            val isSystemMount = mp != null && SYSTEM_MOUNT_PREFIXES.any { p ->
                if (p == "/") mp == "/" else mp == p || mp.startsWith("$p/")
            }
            if (isSystemMount) continue
            val fsType = typeRe.find(trimmed)?.groupValues?.get(1) ?: ""
            val label = labelRe.find(trimmed)?.groupValues?.get(1) ?: ""
            val removable = disk in removableDisks
            // Skip internal UFS disks (sda..sde) unless explicitly marked removable or already mounted under /mnt/homedroid-usb
            val isHomedroidMount = mp?.startsWith("/mnt/homedroid-usb/") == true || mp?.contains("/mnt/usb/") == true
            if (!removable && !isHomedroidMount && disk in setOf("sda", "sdb", "sdc", "sdd", "sde")) continue
            result.add(
                BlockDevice(
                    device = dev,
                    name = name,
                    fsType = fsType,
                    label = label,
                    mountPoint = mp,
                    sizeBytes = sizesBytes[name] ?: 0L,
                    removable = removable,
                )
            )
        }
        return result
    }

    // ---- Kernel Docker Capability Check -----------------------------------------------------

    data class DockerCapabilities(
        val supported: Boolean,
        val configAvailable: Boolean,
        val flags: Map<String, Boolean>,
        val missingRequired: List<String>,
    ) {
        fun toJson(): JSONObject = JSONObject()
            .put("supported", supported)
            .put("configAvailable", configAvailable)
            .put("flags", JSONObject().apply { flags.forEach { (k, v) -> put(k, v) } })
            .put("missingRequired", JSONArray(missingRequired))
    }

    val DOCKER_REQUIRED_FLAGS = listOf("CONFIG_NAMESPACES", "CONFIG_CGROUPS", "CONFIG_OVERLAY_FS")
    val DOCKER_OPTIONAL_FLAGS = listOf(
        "CONFIG_UTS_NS", "CONFIG_NET_NS", "CONFIG_PID_NS", "CONFIG_IPC_NS", "CONFIG_USER_NS",
        "CONFIG_BRIDGE", "CONFIG_VETH",
    )

    fun parseKernelConfig(configText: String?): DockerCapabilities {
        if (configText.isNullOrBlank()) {
            return DockerCapabilities(
                supported = false,
                configAvailable = false,
                flags = emptyMap(),
                missingRequired = DOCKER_REQUIRED_FLAGS,
            )
        }
        val enabled = HashSet<String>()
        for (line in configText.lineSequence()) {
            val t = line.trim()
            if (t.startsWith("CONFIG_") && (t.endsWith("=y") || t.endsWith("=m"))) {
                enabled.add(t.substringBefore('='))
            }
        }
        val allFlags = DOCKER_REQUIRED_FLAGS + DOCKER_OPTIONAL_FLAGS
        val map = allFlags.associateWith { it in enabled }
        val missing = DOCKER_REQUIRED_FLAGS.filter { it !in enabled }
        return DockerCapabilities(
            supported = missing.isEmpty(),
            configAvailable = true,
            flags = map,
            missingRequired = missing,
        )
    }

    // ---- CPU Governor & SELinux -------------------------------------------------------------

    private val SAFE_GOV = Regex("^[a-z0-9_-]{2,32}$")

    fun parseGovernors(raw: String?): List<String> =
        raw.orEmpty().trim().split(Regex("\\s+")).filter { SAFE_GOV.matches(it) }.distinct()

    fun isSafeGovernor(gov: String): Boolean = SAFE_GOV.matches(gov)

    fun parseSelinuxMode(raw: String?): String = when (raw?.trim()?.lowercase()) {
        "enforcing" -> "Enforcing"
        "permissive" -> "Permissive"
        "disabled" -> "Disabled"
        else -> "Unknown"
    }
}
