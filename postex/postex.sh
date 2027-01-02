#!/system/bin/sh
# Post-exploitation for Macaron -M / --magisk.
#
# Runs as Macaron's root shell child while SELinux is permissive (initialized=1).
# It starts Singularity Magisk (the Quest-tuned Magisk fork used by fuguquest;
# tmpfs only, no boot patch), makes sure the manager APK is installed, and
# grants MagiskSU to adb shell (uid 2000) and root (uid 0).
#
# Macaron itself restores the SELinux policy and setenforce=1 after this script
# returns (magiskpolicy --live has already loaded the Magisk policy).
LOG=/data/local/tmp/postex.log
{
	echo "=== postex start: uid=$(id -u 2>/dev/null) enforce=$(getenforce 2>/dev/null) ==="
	cd /data/local/tmp || exit 1
	sync
	echo 3 > /proc/sys/vm/drop_caches 2>/dev/null && echo "[+] drop_caches"

	export IONSTACK_APK=/data/local/tmp/singularity-Magisk.apk
	export IONSTACK_PAYLOAD_RESULT=/data/local/tmp/sl_result
	export SL_RESTART_ZYGOTE=0

	echo "[*] Singularity Magisk (v30.7.2 fork, no zygote restart) ..."
	sh /data/local/tmp/singularity_magisk.sh
	echo "[+] singularity rc=$?"

	# The exploit briefly toggles SELinux state; system_server may be restarting
	# when singularity tries `pm install`, so retry until the package service is
	# available and make sure the manager (same APK/signing key as the staged
	# stub.apk) is installed.
	i=0
	manager=$(pm path com.singularity.magisk 2>/dev/null)
	while [ $i -lt 90 ]; do
		manager=$(pm path com.singularity.magisk 2>/dev/null)
		[ -n "$manager" ] && break
		if service check package 2>/dev/null | grep -q found; then
			pm install -r -g "$IONSTACK_APK" >/data/local/tmp/postex_pm_out 2>&1
			manager=$(pm path com.singularity.magisk 2>/dev/null)
			[ -n "$manager" ] && break
		fi
		sleep 1
		i=$((i + 1))
	done
	if [ -n "$manager" ]; then
		echo "[+] manager installed: $manager"
	else
		echo "[!] manager install failed: $(tail -c 200 /data/local/tmp/postex_pm_out 2>/dev/null)"
	fi

	# Grant MagiskSU to adb shell (2000) and root (0) so `su` works headlessly.
	for u in 2000 0; do
		/data/adb/magisk/magisk64 --sqlite "REPLACE INTO policies (uid,policy,until,logging,notification) VALUES($u,2,0,0,0)" 2>/dev/null
		echo "[+] MagiskSU granted to uid $u"
	done
	echo "=== postex done: enforce=$(getenforce 2>/dev/null) ==="
} >> "$LOG" 2>&1
touch /data/local/tmp/postex_done 2>/dev/null
