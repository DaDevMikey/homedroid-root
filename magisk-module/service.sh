#!/system/bin/sh
# Homedroid Root Companion - late_start service script (Magisk / KernelSU)

MODDIR=${0%/*}

# Wait for boot completion
while [ "$(getprop sys.boot_completed)" != "1" ]; do
  sleep 2
done

# Disable Android 12+ phantom process killer so chroot/server daemons are not SIGKILLed
settings put global settings_enable_monitor_phantom_procs false 2>/dev/null || true

# Whitelist Homedroid from Android Doze / App Standby
dumpsys deviceidle whitelist +dev.homedroid.root 2>/dev/null || true
dumpsys deviceidle whitelist +dev.homedroid 2>/dev/null || true

# Ensure direct USB mount root exists
mkdir -p /mnt/homedroid-usb

# Boost Homedroid OOM score if already started
for pkg in dev.homedroid.root dev.homedroid; do
  for pid in $(pidof "$pkg" 2>/dev/null); do
    echo -900 > "/proc/$pid/oom_score_adj" 2>/dev/null || true
  done
done
