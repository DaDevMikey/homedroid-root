package dev.homedroid

import android.content.Context
import android.system.ErrnoException
import android.system.Os
import java.io.File

/**
 * On-device filesystem layout.
 *
 * Daemons ship inside the APK as lib<name>.so and run from nativeLibraryDir, the only place
 * an app targeting SDK >= 29 may exec from. [bin] holds symlinks with their real names so
 * they are usable from SSH shells.
 */
class Paths(ctx: Context) {
    val libDir = File(ctx.applicationInfo.nativeLibraryDir)
    val root: File = ctx.filesDir
    val bin = File(root, "bin")
    val etc = File(root, "etc")
    val logs = File(root, "logs")
    val home = File(root, "home")
    val www = File(home, "www")
    val tmp: File = ctx.cacheDir
    val caddyfile = File(etc, "Caddyfile")
    /** Caddy snippets Homedroid manages, imported at the end of [caddyfile]. */
    val caddyDir = File(etc, "Caddyfile.d")
    val hostKey = File(etc, "ssh_host_ed25519_key")
    val authorizedKeys = File(home, ".ssh/authorized_keys")
    /** One JSON line per SSH or web terminal session, written by sshd. */
    val sessionLog = File(logs, "ssh-sessions.jsonl")
    /** Commands typed in the phone's shell ("<unix time> <command>"), see [writeShellRc]. */
    val shellHistory = File(home, ".shell_history")
    private val shellRc = File(etc, "mkshrc")

    fun exe(name: String) = File(libDir, "lib$name.so").path

    fun ensure() {
        for (dir in listOf(bin, etc, logs, www, authorizedKeys.parentFile!!)) dir.mkdirs()
        // nativeLibraryDir changes on every app update, so always recreate the links.
        for ((name, lib) in TOOLS) {
            val link = File(bin, name)
            link.delete()
            try {
                Os.symlink(exe(lib), link.path)
            } catch (_: ErrnoException) {
            }
        }
        if (!caddyfile.exists()) caddyfile.writeText(DEFAULT_CADDYFILE)
        File(www, "index.html").let { if (!it.exists()) it.writeText(DEFAULT_INDEX) }
        if (!authorizedKeys.exists()) authorizedKeys.writeText("")
    }

    /**
     * Startup file for interactive SSH shells (mksh reads $ENV). Defines `alpine`, which opens
     * a shell inside Alpine, keeps a history of typed commands, then sources the user's own
     * ~/.mkshrc.
     */
    /** Unlinks any existing file/symlink (even root-owned in app dir) before writing. */
    private fun writeManagedFile(file: File, content: String, executable: Boolean = false) {
        file.parentFile?.mkdirs()
        file.delete()
        try {
            file.writeText(content)
            if (executable) file.setExecutable(true, false)
        } catch (_: Exception) {
            if (RootManager.isRootAvailable()) {
                val p = RootCore.shellEscape(file.path)
                val mode = if (executable) "755" else "644"
                RootManager.execRoot("rm -f $p && printf %s ${RootCore.shellEscape(content)} > $p && chmod $mode $p")
            }
        }
    }

    fun writeShellRc(alpineShell: String?, alpineRun: String?) {
        val missing = "echo \"Alpine is not installed yet: install a module from the Modules screen.\""
        val alpineBin = File(bin, "alpine")
        val prootBin = File(bin, "proot")
        val alpinePath = File(root, "alpine").path
        val chrootWrapper = """
            #!/system/bin/sh
            ALPINE=${RootCore.shellEscape(alpinePath)}
            mountpoint -q "${'$'}ALPINE/proc" || mount -t proc proc "${'$'}ALPINE/proc"
            mountpoint -q "${'$'}ALPINE/sys"  || mount -t sysfs sysfs "${'$'}ALPINE/sys"
            mkdir -p "${'$'}ALPINE/dev/pts"
            mountpoint -q "${'$'}ALPINE/dev/pts" || mount -t devpts devpts "${'$'}ALPINE/dev/pts"
            [ -e "${'$'}ALPINE/dev/null" ]    || mknod -m 666 "${'$'}ALPINE/dev/null" c 1 3
            [ -e "${'$'}ALPINE/dev/zero" ]    || mknod -m 666 "${'$'}ALPINE/dev/zero" c 1 5
            [ -e "${'$'}ALPINE/dev/urandom" ] || mknod -m 666 "${'$'}ALPINE/dev/urandom" c 1 9
            [ -e "${'$'}ALPINE/dev/tty" ]     || mknod -m 666 "${'$'}ALPINE/dev/tty" c 5 0
            if [ ${'$'}# -eq 0 ]; then
              exec /system/bin/chroot "${'$'}ALPINE" /bin/sh -l
            else
              exec /system/bin/chroot "${'$'}ALPINE" "${'$'}@"
            fi
        """.trimIndent() + "\n"
        if (alpineShell != null) {
            val script = if (RootManager.isRootAvailable()) chrootWrapper else "#!/system/bin/sh\nexec $alpineShell \"\$@\"\n"
            writeManagedFile(alpineBin, script, executable = true)
            if (RootManager.isRootAvailable()) {
                writeManagedFile(prootBin, chrootWrapper, executable = true)
            }
        } else {
            writeManagedFile(alpineBin, "#!/system/bin/sh\n$missing\nexit 1\n", executable = true)
        }
        trimHistory()
        val tailscaleAlias = "alias tailscale='tailscale --socket=${File(root, "tailscale/tailscaled.sock").path}'\n"
        val torrentFn = "torrent() { ${if (alpineRun != null) "${alpineBin.path} /usr/local/bin/torrent \"\$@\"" else missing}; }\n"
        val homeFix = "[ -z \"\$HOME\" ] || [ \"\$HOME\" = \"/\" ] && export HOME=${RootCore.shellEscape(home.path)}\n" +
            "export PATH=\"${bin.path}:/product/bin:/debug_ramdisk:/sbin:/vendor/bin:/system/bin:/system/xbin:\$PATH\"\n"
        val helpers = "uid() { id \"\$@\"; }\n" +
            "ports() { ss -tulpn 2>/dev/null || netstat -tulpn 2>/dev/null; }\n" +
            "logs() { ls -la ${RootCore.shellEscape(logs.path)}; }\n" +
            "help() { echo 'Homedroid Root Shell (UID 0):'; echo '  alpine [cmd]  - enter Alpine chroot (or run command)'; echo '  tailscale     - Tailscale CLI'; echo '  torrent       - torrent helper'; echo '  ports         - list listening ports'; echo '  logs          - list service logs'; echo '  uid           - show current uid/gid'; }\n"
        writeManagedFile(
            shellRc,
            homeFix +
                "alias alpine='${alpineBin.path}'\n" +
                tailscaleAlias +
                torrentFn +
                helpers +
                HISTORY_HOOK.replace("\"\$HOME/.shell_history\"", RootCore.shellEscape(shellHistory.path)) +
                "[ -f \"\$HOME/.mkshrc\" ] && . \"\$HOME/.mkshrc\"\n",
        )
        writeManagedFile(
            File(shellRc.parentFile, "bashrc"),
            homeFix +
                "alias alpine='${alpineBin.path}'\n" +
                tailscaleAlias +
                torrentFn +
                helpers +
                "[ -f \"\$HOME/.bashrc\" ] && . \"\$HOME/.bashrc\"\n",
        )
    }

    /** Keeps the shell history file short; it only ever grows otherwise. */
    private fun trimHistory() {
        if (shellHistory.length() < 256 * 1024) return
        val lines = shellHistory.readLines()
        shellHistory.writeText(lines.takeLast(1000).joinToString("\n", postfix = "\n"))
    }

    /** Environment shared by every daemon (on top of the app's own). */
    fun env(): Map<String, String> = mapOf(
        "HOME" to home.path,
        "TMPDIR" to tmp.path,
        "PATH" to "${bin.path}:/product/bin:/debug_ramdisk:/sbin:/vendor/bin:/system/bin:/system/xbin",
        "SHELL" to "/system/bin/sh",
        "ENV" to shellRc.path,
        "LANG" to "C.UTF-8",
        "XDG_CONFIG_HOME" to "${home.path}/.config",
        "XDG_DATA_HOME" to "${home.path}/.local/share",
    )

    companion object {
        /**
         * Android's mksh has no history file, so the prompt records the last command: ${|…;}
         * runs in the shell itself, so remembering the previous entry costs no process.
         */
        private val HISTORY_HOOK = """
            _homedroid_history() {
            	REPLY=
            	typeset c
            	c=${'$'}(fc -ln -1 2>/dev/null) || return 0
            	c=${'$'}{c#${'$'}'\t'}
            	[[ -n ${'$'}c && ${'$'}c != "${'$'}_homedroid_last" ]] || return 0
            	_homedroid_last=${'$'}c
            	print -r -- "${'$'}{EPOCHREALTIME%.*} ${'$'}c" >> "${'$'}HOME/.shell_history"
            }
            [[ -o interactive ]] && PS1='${'$'}{|_homedroid_history;}'"${'$'}PS1"
        """.trimIndent() + "\n"

        /** Command name to bundled binary; tailscaled is also the CLI when run as "tailscale". */
        val TOOLS = listOf("sshd", "caddy", "cloudflared", "proot", "tailscaled").associateWith { it } +
            ("tailscale" to "tailscaled")

        private val DEFAULT_CADDYFILE = """
            {
            	# Ports < 1024 need root and public TLS is terminated by the Cloudflare tunnel.
            	auto_https off
            }

            :8080 {
            	root * {${'$'}HOME}/www
            	encode gzip
            	file_server
            }
        """.trimIndent() + "\n"

        private const val DEFAULT_INDEX =
            "<!doctype html><title>Homedroid</title><h1>It works!</h1>" +
                "<p>Served by Caddy from an Android phone. Edit ~/www over SFTP.</p>\n"
    }
}
