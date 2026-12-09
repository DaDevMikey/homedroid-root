package dev.homedroid

import android.content.Context
import android.os.Process as AndroidProcess
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Root execution engine (`su -c`) for Homedroid:
 * - Native chroot availability & execution
 * - 24/7 Server Power (sysfs charging bypass / thresholds)
 * - Privileged ports (80/443 iptables NAT redirect)
 * - Direct USB / block device mounting (/dev/block/sd*)
 * - Anti-kill & Samsung Freecess hardening (phantom procs, oom_score_adj -900, kernel wakelock)
 * - Kernel Docker capability check & dockerd/Portainer setup
 */
object RootManager {
    private const val KERNEL_WAKELOCK_NAME = "homedroid_server"
    private const val USB_MOUNT_ROOT = "/mnt/homedroid-usb"

    @Volatile private var cachedRoot: Boolean? = null
    @Volatile private var cachedSuPath: String? = null
    @Volatile private var cachedChargeNode: RootCore.BatteryNode? = null
    @Volatile private var chargeNodeProbed = false
    @Volatile private var cachedDockerCaps: RootCore.DockerCapabilities? = null
    @Volatile private var lastChargingDisabled = false

    private val SU_CANDIDATES = listOf(
        "/product/bin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/debug_ramdisk/su",
        "/data/adb/ksu/bin/su",
        "/data/adb/magisk/su",
    )

    data class CmdResult(val code: Int, val output: String) {
        val ok get() = code == 0
    }

    /** Resolves the absolute path to `su` so `setsid` and `ProcessBuilder` never fail on PATH lookups. */
    fun suBinary(refresh: Boolean = false): String {
        if (!refresh) cachedSuPath?.let { return it }
        val found = SU_CANDIDATES.firstOrNull { File(it).let { f -> f.exists() && f.canExecute() } } ?: "su"
        cachedSuPath = found
        return found
    }

    /** Checks whether `su -c id` succeeds with uid=0. Pass [refresh] = true to re-probe. */
    fun isRootAvailable(refresh: Boolean = false): Boolean {
        if (!refresh) cachedRoot?.let { return it }
        if (refresh) suBinary(refresh = true)
        val ok = try {
            val res = execRoot("id", timeoutSec = 5)
            res.ok && res.output.contains("uid=0")
        } catch (_: Exception) {
            false
        }
        cachedRoot = ok
        return ok
    }

    /** Executes [script] as UID 0 via `su -c`. */
    fun execRoot(script: String, timeoutSec: Long = 15): CmdResult {
        return try {
            val p = ProcessBuilder(suBinary(), "-c", script)
                .redirectErrorStream(true)
                .start()
            p.outputStream.close()
            val out = p.inputStream.bufferedReader().readText()
            val finished = p.waitFor(timeoutSec, TimeUnit.SECONDS)
            if (!finished) {
                p.destroyForcibly()
                CmdResult(-1, "root command timed out after ${timeoutSec}s")
            } else {
                CmdResult(p.exitValue(), out.trim())
            }
        } catch (e: Exception) {
            CmdResult(-1, e.message ?: "su execution failed")
        }
    }

    /** Builds a ProcessBuilder argv list that runs [script] via `su -c`. */
    fun suCommand(script: String): List<String> = listOf(suBinary(), "-c", script)

    // ---- Anti-Kill & Samsung Freecess Hardening ---------------------------------------------

    fun applyAntiKill(ctx: Context, childPids: List<Int> = emptyList()): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        val myPid = AndroidProcess.myPid()
        val pids = (listOf(myPid) + childPids).distinct().filter { it > 0 }
        val script = buildString {
            append("settings put global settings_enable_monitor_phantom_procs false 2>/dev/null || true\n")
            append("dumpsys deviceidle whitelist +").append(RootCore.shellEscape(ctx.packageName)).append(" >/dev/null 2>&1 || true\n")
            for (pid in pids) {
                append("if [ -w /proc/").append(pid).append("/oom_score_adj ]; then echo -900 > /proc/").append(pid).append("/oom_score_adj 2>/dev/null || true; fi\n")
            }
            append("if [ -w /sys/power/wake_lock ]; then echo ").append(KERNEL_WAKELOCK_NAME).append(" > /sys/power/wake_lock 2>/dev/null || true; fi\n")
        }
        return execRoot(script)
    }

    fun boostPid(pid: Int) {
        if (pid <= 0 || !isRootAvailable()) return
        execRoot("echo -900 > /proc/$pid/oom_score_adj 2>/dev/null || true", timeoutSec = 3)
    }

    fun releaseKernelWakelock() {
        if (!isRootAvailable()) return
        execRoot("if [ -w /sys/power/wake_unlock ]; then echo $KERNEL_WAKELOCK_NAME > /sys/power/wake_unlock 2>/dev/null || true; fi", timeoutSec = 5)
    }

    // ---- 24/7 Server Power (sysfs charging control) -----------------------------------------

    fun detectChargeNode(): RootCore.BatteryNode? {
        if (chargeNodeProbed) return cachedChargeNode
        if (!isRootAvailable()) return null
        val res = execRoot("ls /sys/class/power_supply/battery/ 2>/dev/null || true", timeoutSec = 5)
        val files = res.output.lineSequence().map { it.trim() }.filter { it.isNotEmpty() }.toList()
        cachedChargeNode = RootCore.findChargeNode(files)
        chargeNodeProbed = true
        return cachedChargeNode
    }

    fun powerStatus(ctx: Context): JSONObject {
        val cfg = Config(ctx)
        val dev = Device(ctx)
        val rootOk = isRootAvailable()
        val node = if (rootOk) detectChargeNode() else null
        var nodeValue = ""
        var currentUa = 0L
        if (rootOk && node != null) {
            val res = execRoot(
                "cat ${RootCore.shellEscape(node.path)} 2>/dev/null; echo '---'; cat /sys/class/power_supply/battery/current_now 2>/dev/null || true",
                timeoutSec = 5,
            )
            val parts = res.output.split("---")
            nodeValue = parts.getOrNull(0)?.trim().orEmpty()
            currentUa = parts.getOrNull(1)?.trim()?.toLongOrNull() ?: 0L
        }
        val bypassActive = node != null && nodeValue == node.disableValue
        lastChargingDisabled = bypassActive
        return JSONObject()
            .put("rootAvailable", rootOk)
            .put("supported", node != null)
            .put("node", node?.name ?: JSONObject.NULL)
            .put("nodePath", node?.path ?: JSONObject.NULL)
            .put("bypassActive", bypassActive)
            .put("enabled", cfg.powerLimitEnabled)
            .put("minPct", cfg.powerMinPct)
            .put("maxPct", cfg.powerMaxPct)
            .put("battery", dev.batteryPercent)
            .put("batteryTemp", dev.batteryTempC.toDouble())
            .put("charging", dev.charging)
            .put("currentMa", currentUa / 1000)
    }

    fun setChargingBypass(disableCharging: Boolean): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        val node = detectChargeNode() ?: return CmdResult(-1, "no supported battery control sysfs node found")
        val v = if (disableCharging) node.disableValue else node.enableValue
        val res = execRoot("echo ${RootCore.shellEscape(v)} > ${RootCore.shellEscape(node.path)}")
        if (res.ok) lastChargingDisabled = disableCharging
        return res
    }

    /** Periodic check called by ServerService when 24/7 Server Power limit is enabled. */
    fun enforcePowerThresholds(ctx: Context) {
        val cfg = Config(ctx)
        if (!cfg.powerLimitEnabled || !isRootAvailable()) return
        val node = detectChargeNode() ?: return
        val dev = Device(ctx)
        val wantDisabled = RootCore.shouldDisableCharging(
            capacity = dev.batteryPercent,
            minPct = cfg.powerMinPct,
            maxPct = cfg.powerMaxPct,
            currentlyDisabled = lastChargingDisabled,
        )
        if (wantDisabled != lastChargingDisabled) {
            setChargingBypass(wantDisabled)
        } else {
            // Ensure sysfs node matches our expected state (some kernels reset it on cable replug)
            val cur = execRoot("cat ${RootCore.shellEscape(node.path)} 2>/dev/null || true", timeoutSec = 3).output.trim()
            val wantVal = if (wantDisabled) node.disableValue else node.enableValue
            if (cur.isNotEmpty() && cur != wantVal) {
                execRoot("echo ${RootCore.shellEscape(wantVal)} > ${RootCore.shellEscape(node.path)}", timeoutSec = 3)
            }
        }
    }

    // ---- Privileged Ports (80 / 443 iptables NAT) ------------------------------------------

    fun applyPrivilegedPorts(ctx: Context, enable: Boolean? = null): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        val cfg = Config(ctx)
        val on = enable ?: cfg.privilegedPortsEnabled
        val httpTarget = if (cfg.privilegedPortsTarget == "dashboard") cfg.dashboardPort else cfg.webPort
        val httpsTarget = if (cfg.privilegedPortsTarget == "dashboard") cfg.dashboardPort else 8443
        // Always clear old rules first if disabling or changing target, then add if enabled.
        val clear = RootCore.iptablesCommands(cfg.webPort, 8443, false) +
            RootCore.iptablesCommands(cfg.dashboardPort, cfg.dashboardPort, false)
        val cmds = if (on) clear + RootCore.iptablesCommands(httpTarget, httpsTarget, true) else clear
        return execRoot(cmds.joinToString("\n"))
    }

    // ---- Direct USB / Block Storage Mounts --------------------------------------------------

    fun listBlockDevices(): List<RootCore.BlockDevice> {
        if (!isRootAvailable()) return emptyList()
        val script = """
            blkid /dev/block/sd* 2>/dev/null || true
            echo "===MOUNTS==="
            cat /proc/mounts 2>/dev/null || true
            echo "===REMOVABLE==="
            for d in /sys/block/sd*; do
              [ -e "${'$'}d/removable" ] && echo "${'$'}(basename "${'$'}d"):${'$'}(cat "${'$'}d/removable" 2>/dev/null)"
            done
            echo "===SIZES==="
            for p in /sys/class/block/sd*; do
              [ -e "${'$'}p/size" ] && echo "${'$'}(basename "${'$'}p"):${'$'}(cat "${'$'}p/size" 2>/dev/null)"
            done
        """.trimIndent()
        val res = execRoot(script, timeoutSec = 10)
        if (!res.ok) return emptyList()
        val sections = res.output.split("===MOUNTS===", "===REMOVABLE===", "===SIZES===")
        val blkid = sections.getOrNull(0).orEmpty()
        val mounts = sections.getOrNull(1).orEmpty()
        val removable = sections.getOrNull(2).orEmpty().lineSequence()
            .mapNotNull { line ->
                val parts = line.trim().split(':')
                if (parts.size == 2 && parts[1] == "1") parts[0] else null
            }.toSet()
        val sizes = sections.getOrNull(3).orEmpty().lineSequence()
            .mapNotNull { line ->
                val parts = line.trim().split(':')
                val sectors = parts.getOrNull(1)?.toLongOrNull() ?: return@mapNotNull null
                parts[0] to (sectors * 512L)
            }.toMap()
        return RootCore.parseBlockDevices(blkid, mounts, removable, sizes)
    }

    fun mountBlockDevice(ctx: Context, device: String, mountName: String, fsType: String = "auto"): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        if (!RootCore.isSafeBlockDevice(device)) return CmdResult(-1, "invalid block device $device")
        if (!RootCore.isSafeMountName(mountName)) return CmdResult(-1, "invalid mount name $mountName")
        val hostTarget = "$USB_MOUNT_ROOT/$mountName"
        val alpine = Alpine(ctx, Paths(ctx))
        val guestTarget = "${alpine.root.path}/mnt/usb/$mountName"
        val typeFlag = if (fsType.isNotBlank() && fsType != "auto" && fsType.all { it.isLetterOrDigit() }) {
            "-t $fsType "
        } else {
            ""
        }
        val script = buildString {
            append("set -e\n")
            append("mkdir -p ").append(RootCore.shellEscape(hostTarget)).append('\n')
            append("if ! grep -qF ").append(RootCore.shellEscape(" $hostTarget ")).append(" /proc/mounts; then\n")
            append("  mount ").append(typeFlag).append(RootCore.shellEscape(device)).append(' ').append(RootCore.shellEscape(hostTarget)).append('\n')
            append("fi\n")
            if (alpine.installed) {
                append("mkdir -p ").append(RootCore.shellEscape(guestTarget)).append('\n')
                append("if ! grep -qF ").append(RootCore.shellEscape(" $guestTarget ")).append(" /proc/mounts; then\n")
                append("  mount --bind ").append(RootCore.shellEscape(hostTarget)).append(' ').append(RootCore.shellEscape(guestTarget)).append('\n')
                append("fi\n")
            }
        }
        return execRoot(script)
    }

    fun unmountBlockDevice(ctx: Context, mountPoint: String): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        if (!mountPoint.startsWith("$USB_MOUNT_ROOT/")) return CmdResult(-1, "refusing to unmount non-homedroid path")
        val name = mountPoint.removePrefix("$USB_MOUNT_ROOT/").trim('/')
        if (!RootCore.isSafeMountName(name)) return CmdResult(-1, "invalid mount name")
        val alpine = Alpine(ctx, Paths(ctx))
        val guestTarget = "${alpine.root.path}/mnt/usb/$name"
        val script = buildString {
            append("umount ").append(RootCore.shellEscape(guestTarget)).append(" 2>/dev/null || umount -l ").append(RootCore.shellEscape(guestTarget)).append(" 2>/dev/null || true\n")
            append("umount ").append(RootCore.shellEscape(mountPoint)).append(" 2>/dev/null || umount -l ").append(RootCore.shellEscape(mountPoint)).append('\n')
        }
        return execRoot(script)
    }

    // ---- Kernel Docker Capability Check & Toggle --------------------------------------------

    fun dockerCapabilities(refresh: Boolean = false): RootCore.DockerCapabilities {
        if (!refresh) cachedDockerCaps?.let { return it }
        if (!isRootAvailable()) return RootCore.parseKernelConfig(null)
        val res = execRoot("zcat /proc/config.gz 2>/dev/null | grep -E '^CONFIG_(NAMESPACES|CGROUPS|OVERLAY_FS|UTS_NS|NET_NS|PID_NS|IPC_NS|USER_NS|BRIDGE|VETH)=' || true", timeoutSec = 10)
        val caps = RootCore.parseKernelConfig(if (res.ok) res.output else null)
        cachedDockerCaps = caps
        return caps
    }

    fun dockerStatus(ctx: Context): JSONObject {
        val cfg = Config(ctx)
        val caps = dockerCapabilities()
        val alpine = Alpine(ctx, Paths(ctx))
        val dockerdBin = File(alpine.root, "usr/bin/dockerd")
        val installed = alpine.installed && dockerdBin.exists()
        val running = if (installed && isRootAvailable()) {
            execRoot("pgrep -x dockerd >/dev/null 2>&1 && echo 1 || echo 0", timeoutSec = 3).output.trim() == "1"
        } else {
            false
        }
        return JSONObject()
            .put("capabilities", caps.toJson())
            .put("installed", installed)
            .put("running", running)
            .put("enabled", cfg.dockerEnabled)
    }

    /** Installs docker + docker-cli-compose inside Alpine via chroot apk and optionally starts dockerd. */
    fun installDocker(ctx: Context, log: (String) -> Unit): Int {
        val alpine = Alpine(ctx, Paths(ctx))
        alpine.ensure(log)
        val script = """
            apk update
            apk add --no-cache docker docker-cli-compose cgroup-tools iptables
            mkdir -p /etc/docker /var/lib/docker
            echo '{"storage-driver":"overlay2"}' > /etc/docker/daemon.json
        """.trimIndent()
        return alpine.run(script, log)
    }

    fun dockerDaemonSpec(ctx: Context, alpine: Alpine): Spec? {
        val cfg = Config(ctx)
        if (!cfg.dockerEnabled || !isRootAvailable() || !alpine.installed) return null
        if (!File(alpine.root, "usr/bin/dockerd").exists()) return null
        val cmd = alpine.command(listOf("/usr/bin/dockerd", "--config-file=/etc/docker/daemon.json"))
        return Spec("dockerd", cmd, alpine.processEnv())
    }

    // ---- System Tuning (CPU Governor, IP Forward, SELinux) ----------------------------------

    fun systemTuningStatus(): JSONObject {
        if (!isRootAvailable()) {
            return JSONObject()
                .put("cpuGovernor", JSONObject.NULL)
                .put("availableGovernors", JSONArray())
                .put("ipForward", false)
                .put("selinuxMode", "Unknown")
        }
        val script = """
            cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor 2>/dev/null || true
            echo "===GOVS==="
            cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_available_governors 2>/dev/null || true
            echo "===FWD==="
            cat /proc/sys/net/ipv4/ip_forward 2>/dev/null || echo 0
            echo "===SEL==="
            getenforce 2>/dev/null || true
        """.trimIndent()
        val res = execRoot(script, timeoutSec = 5)
        val parts = res.output.split("===GOVS===", "===FWD===", "===SEL===")
        val curGov = parts.getOrNull(0)?.trim()?.ifEmpty { null }
        val govs = RootCore.parseGovernors(parts.getOrNull(1))
        val ipFwd = parts.getOrNull(2)?.trim() == "1"
        val selinux = RootCore.parseSelinuxMode(parts.getOrNull(3))
        return JSONObject()
            .put("cpuGovernor", curGov ?: JSONObject.NULL)
            .put("availableGovernors", JSONArray(govs))
            .put("ipForward", ipFwd)
            .put("selinuxMode", selinux)
    }

    fun setCpuGovernor(gov: String): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        if (!RootCore.isSafeGovernor(gov)) return CmdResult(-1, "invalid governor $gov")
        val esc = RootCore.shellEscape(gov)
        return execRoot("for g in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do [ -w \"\$g\" ] && echo $esc > \"\$g\" 2>/dev/null || true; done")
    }

    fun setIpForward(enabled: Boolean): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        val v = if (enabled) "1" else "0"
        return execRoot("echo $v > /proc/sys/net/ipv4/ip_forward && echo $v > /proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null || true")
    }

    fun setSelinuxPermissive(permissive: Boolean): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        return execRoot("setenforce ${if (permissive) "0" else "1"}")
    }

    // ---- USB-C Direct Network (RNDIS / Tethering) -------------------------------------------

    fun usbNetStatus(): JSONObject {
        if (!isRootAvailable()) return JSONObject().put("active", false).put("ip", JSONObject.NULL)
        val res = execRoot(
            "for iface in usb0 rndis0 ncm0; do ip -4 -o addr show \"\$iface\" 2>/dev/null; done",
            timeoutSec = 3,
        )
        val ip = Regex("""inet\s+([0-9.]+)/""").find(res.output)?.groupValues?.get(1)
        return JSONObject().put("active", ip != null).put("ip", ip ?: JSONObject.NULL)
    }

    fun setUsbTethering(enable: Boolean): CmdResult {
        if (!isRootAvailable()) return CmdResult(-1, "root unavailable")
        return if (enable) {
            execRoot("svc usb setFunctions rndis 2>/dev/null || setprop sys.usb.config rndis,adb", timeoutSec = 5)
        } else {
            execRoot("svc usb setFunctions 2>/dev/null || svc usb setFunctions mtp 2>/dev/null || setprop sys.usb.config mtp,adb", timeoutSec = 5)
        }
    }

    /** Full root status summary for /api/root/status. */
    fun statusJson(ctx: Context): JSONObject {
        val cfg = Config(ctx)
        val rootOk = isRootAvailable()
        val alpine = Alpine(ctx, Paths(ctx))
        val mode = when {
            !rootOk -> "proot"
            cfg.fullRootMode -> "full-root"
            cfg.useChroot -> "chroot"
            else -> "proot"
        }
        return JSONObject()
            .put("rootAvailable", rootOk)
            .put("suBinary", if (rootOk) suBinary() else JSONObject.NULL)
            .put("fullRootMode", cfg.fullRootMode)
            .put("executionMode", mode)
            .put("useChroot", cfg.useChroot)
            .put("antiKillEnabled", cfg.antiKillEnabled)
            .put("privilegedPortsEnabled", cfg.privilegedPortsEnabled)
            .put("privilegedPortsTarget", cfg.privilegedPortsTarget)
            .put("power", powerStatus(ctx))
            .put("docker", dockerStatus(ctx))
            .put("system", systemTuningStatus())
            .put("usbNet", usbNetStatus())
            .put("blockDevices", JSONArray().apply { listBlockDevices().forEach { put(it.toJson()) } })
            .put("alpineInstalled", alpine.installed)
    }
}
