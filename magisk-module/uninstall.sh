#!/system/bin/sh
# Cleanup on module removal
settings delete global settings_enable_monitor_phantom_procs 2>/dev/null || true
rm -rf /mnt/homedroid-usb 2>/dev/null || true
