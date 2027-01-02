PREFIX ?= /usr
DESTDIR ?=
LIBDIR = $(PREFIX)/lib
SYSCONFDIR ?= /etc
LOCALSTATEDIR ?= /var
SELINUX_DEVEL ?= /usr/share/selinux/devel/Makefile

install: install-common install-dracut install-mkinitcpio install-power install-qos install-charge-full-now install-gamemode install-secboot install-secboot-mkinitcpio install-verified-root install-usb-gadget install-cec install-control install-memory

install-common:
	install -Dm755 libexec/aurora-initrd-root $(DESTDIR)$(LIBDIR)/aurora/aurora-initrd-root
	install -Dm755 libexec/aurora-firstboot $(DESTDIR)$(LIBDIR)/aurora/aurora-firstboot
	install -Dm755 libexec/aurora-firstboot-handoff $(DESTDIR)$(LIBDIR)/aurora/aurora-firstboot-handoff
	install -Dm755 libexec/aurora-gpu-ready $(DESTDIR)$(LIBDIR)/aurora/aurora-gpu-ready
	install -Dm755 libexec/aurora-password-hook $(DESTDIR)$(LIBDIR)/aurora/aurora-password-hook
	install -Dm755 libexec/aurora-recovery-key $(DESTDIR)$(LIBDIR)/aurora/aurora-recovery-key
	install -Dm755 libexec/aurora-install-report $(DESTDIR)$(LIBDIR)/aurora/aurora-install-report
	install -Dm755 libexec/aurora-growfs-needed $(DESTDIR)$(LIBDIR)/aurora/aurora-growfs-needed
	install -Dm755 images/harden-grub.py $(DESTDIR)$(LIBDIR)/aurora/aurora-harden-grub
	install -Dm644 vendor/omarchy-mac-encrypt $(DESTDIR)$(LIBDIR)/aurora/vendor/omarchy-mac-encrypt
	install -Dm644 vendor/provenance.json $(DESTDIR)$(PREFIX)/share/doc/aurora-firstboot/provenance.json
	install -Dm644 systemd/aurora-initrd-root.service $(DESTDIR)$(LIBDIR)/aurora/initrd/aurora-initrd-root.service
	install -Dm644 systemd/aurora-root-sysroot.conf $(DESTDIR)$(LIBDIR)/aurora/initrd/aurora-root-sysroot.conf
	install -Dm644 systemd/aurora-root-mapper.conf $(DESTDIR)$(LIBDIR)/aurora/initrd/aurora-root-mapper.conf
	install -Dm644 systemd/aurora-firstboot.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-firstboot.service
	install -Dm644 systemd/aurora-gpu-ready.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-gpu-ready.service
	install -Dm644 systemd/aurora-disk-rekey.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-disk-rekey.service
	install -Dm644 systemd/aurora-recovery-key.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-recovery-key.service
	install -Dm644 systemd/aurora-recovery-key-done.path $(DESTDIR)$(LIBDIR)/systemd/system/aurora-recovery-key-done.path
	install -Dm644 systemd/aurora-recovery-key-done.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-recovery-key-done.service
	install -Dm644 systemd/user/aurora-recovery-key-show.path $(DESTDIR)$(LIBDIR)/systemd/user/aurora-recovery-key-show.path
	install -Dm644 systemd/user/aurora-recovery-key-show.service $(DESTDIR)$(LIBDIR)/systemd/user/aurora-recovery-key-show.service
# Every graphical session watches for the owner-only copy; only the owner's sees it.
	install -dm755 $(DESTDIR)$(LIBDIR)/systemd/user/graphical-session.target.wants
	ln -sfn ../aurora-recovery-key-show.path $(DESTDIR)$(LIBDIR)/systemd/user/graphical-session.target.wants/aurora-recovery-key-show.path
# Starts by itself on a fresh installation (its condition), so no preset enables it.
	install -Dm644 systemd/aurora-install-report.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-install-report.service
	install -dm755 $(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants
	ln -sfn ../aurora-install-report.service $(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants/aurora-install-report.service
	install -Dm644 systemd/user/aurora-install-report-ask.path $(DESTDIR)$(LIBDIR)/systemd/user/aurora-install-report-ask.path
	install -Dm644 systemd/user/aurora-install-report-ask.service $(DESTDIR)$(LIBDIR)/systemd/user/aurora-install-report-ask.service
	ln -sfn ../aurora-install-report-ask.path $(DESTDIR)$(LIBDIR)/systemd/user/graphical-session.target.wants/aurora-install-report-ask.path
	install -Dm644 systemd/aurora-initrd-keymap.path $(DESTDIR)$(LIBDIR)/systemd/system/aurora-initrd-keymap.path
	install -Dm644 systemd/aurora-initrd-keymap.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-initrd-keymap.service
	install -Dm644 systemd/aurora-display-manager.conf $(DESTDIR)$(LIBDIR)/systemd/system/display-manager.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-greetd-gpu.conf $(DESTDIR)$(LIBDIR)/systemd/system/greetd.service.d/aurora-gpu-ready.conf
	install -Dm644 systemd/aurora-plasmalogin-plymouth.conf $(DESTDIR)$(LIBDIR)/systemd/system/plasmalogin.service.d/aurora-gpu-ready.conf
	install -Dm644 systemd/aurora-plasmalogin-notch.conf $(DESTDIR)$(LIBDIR)/systemd/system/plasmalogin.service.d/aurora-notch.conf
	install -Dm644 systemd/aurora-getty.conf $(DESTDIR)$(LIBDIR)/systemd/system/getty@.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-getty.conf $(DESTDIR)$(LIBDIR)/systemd/system/kmsconvt@.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-getty.conf $(DESTDIR)$(LIBDIR)/systemd/system/kmscon.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-getty.conf $(DESTDIR)$(LIBDIR)/systemd/system/console-getty.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-plasma-setup.conf $(DESTDIR)$(LIBDIR)/systemd/system/plasma-setup.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-plymouth-quit.conf $(DESTDIR)$(LIBDIR)/systemd/system/plymouth-quit.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-getty.conf $(DESTDIR)$(LIBDIR)/systemd/system/serial-getty@.service.d/aurora-firstboot.conf
	install -Dm644 systemd/aurora-growfs-root.conf $(DESTDIR)$(LIBDIR)/systemd/system/systemd-growfs-root.service.d/aurora-growfs.conf
	install -Dm644 systemd/aurora-growfs.conf $(DESTDIR)$(LIBDIR)/systemd/system/systemd-growfs@.service.d/aurora-growfs.conf
	install -Dm644 udev/85-aurora-hide-apple-partitions.rules $(DESTDIR)$(LIBDIR)/udev/rules.d/85-aurora-hide-apple-partitions.rules

install-power:
	install -Dm755 power/aurora-power-budget $(DESTDIR)$(PREFIX)/libexec/aurora/aurora-power-budget
	install -Dm644 power/aurora-power-budget.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-power-budget.service
	install -Dm755 power/aurora-power-modes $(DESTDIR)$(PREFIX)/libexec/aurora/aurora-power-modes
	install -Dm644 power/aurora-power-modes.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-power-modes.service
	install -Dm644 power/power-modes.conf $(DESTDIR)$(SYSCONFDIR)/aurora/power-modes.conf
	install -Dm644 power/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-power-budget/README.md
	install -Dm644 power/DESIGN.md $(DESTDIR)$(PREFIX)/share/doc/aurora-power-budget/DESIGN.md

install-qos:
	install -Dm755 power/aurora-qos $(DESTDIR)$(PREFIX)/libexec/aurora/aurora-qos
	install -dm755 $(DESTDIR)$(PREFIX)/libexec/aurora/aurora_qos
	install -m644 power/aurora_qos/__init__.py \
		power/aurora_qos/compositor_rt.py \
		power/aurora_qos/config.py \
		power/aurora_qos/conflict.py \
		power/aurora_qos/daemon.py \
		power/aurora_qos/enforcer.py \
		power/aurora_qos/pipewire.py \
		power/aurora_qos/power.py \
		power/aurora_qos/state.py \
		power/aurora_qos/syscalls.py \
		power/aurora_qos/topology.py \
		$(DESTDIR)$(PREFIX)/libexec/aurora/aurora_qos/
	install -dm755 $(DESTDIR)$(PREFIX)/libexec/aurora/aurora_qos/adapters
	install -m644 power/aurora_qos/adapters/__init__.py \
		power/aurora_qos/adapters/base.py \
		power/aurora_qos/adapters/fallback.py \
		power/aurora_qos/adapters/gnome.py \
		power/aurora_qos/adapters/hyprland.py \
		power/aurora_qos/adapters/kwin.py \
		power/aurora_qos/adapters/niri.py \
		power/aurora_qos/adapters/sway.py \
		$(DESTDIR)$(PREFIX)/libexec/aurora/aurora_qos/adapters/
	install -Dm644 power/aurora-qos.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-qos.service
	install -Dm644 power/qos.conf $(DESTDIR)$(SYSCONFDIR)/aurora/qos.conf
	install -Dm644 power/kwin/aurora-qos-observer.js $(DESTDIR)$(PREFIX)/share/aurora/qos/kwin-observer.js
	install -Dm644 power/QOS.md $(DESTDIR)$(PREFIX)/share/doc/aurora-qos/QOS.md

# USB device mode: network, serial port and optional disk for a USB host
# (usb-gadget/README.md). Started by udev; nothing to enable.
install-usb-gadget:
	install -Dm755 usb-gadget/aurora-usb-gadget $(DESTDIR)$(PREFIX)/bin/aurora-usb-gadget
	install -Dm644 usb-gadget/aurora-usb-gadget@.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-usb-gadget@.service
	install -Dm644 usb-gadget/86-aurora-usb-gadget.rules $(DESTDIR)$(LIBDIR)/udev/rules.d/86-aurora-usb-gadget.rules
	install -Dm644 usb-gadget/usb-gadget.conf $(DESTDIR)$(SYSCONFDIR)/aurora/usb-gadget.conf
	install -Dm644 usb-gadget/aurora-usb-gadget.xml $(DESTDIR)$(LIBDIR)/firewalld/zones/aurora-usb-gadget.xml
	install -Dm644 usb-gadget/aurora-usb-share.xml $(DESTDIR)$(LIBDIR)/firewalld/zones/aurora-usb-share.xml
	install -Dm644 usb-gadget/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-usb-gadget/README.md

# Charge to Full Now (power/README.md): the command, the one-shot service, the
# boot-time restore and the polkit rule for the active local user.  Enable the
# restore unit (systemctl enable aurora-charge-full-now-restore.service).
install-charge-full-now:
	install -Dm755 power/aurora-charge-full-now $(DESTDIR)$(PREFIX)/bin/aurora-charge-full-now
	install -Dm644 power/aurora-charge-full-now.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-charge-full-now.service
	install -Dm644 power/aurora-charge-full-now-restore.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-charge-full-now-restore.service
	install -Dm644 'power/aurora-charge-full-now-schedule@.service' '$(DESTDIR)$(LIBDIR)/systemd/system/aurora-charge-full-now-schedule@.service'
	install -Dm644 power/50-aurora-charge-full-now.rules $(DESTDIR)$(PREFIX)/share/polkit-1/rules.d/50-aurora-charge-full-now.rules
	install -dm755 $(DESTDIR)$(LOCALSTATEDIR)/lib/aurora/charge-full-now

# Optional, not part of install: the GNOME Shell 50/51 quick settings toggle for
# aurora-charge-full-now (gnome/README.md).  Installed system wide it stays off
# until a user runs gnome-extensions enable charge-full-now@aurorasilicon.org.
GNOME_EXT = charge-full-now@aurorasilicon.org
install-gnome-charge-full-now:
	install -Dm644 gnome/$(GNOME_EXT)/metadata.json $(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/$(GNOME_EXT)/metadata.json
	install -Dm644 gnome/$(GNOME_EXT)/extension.js $(DESTDIR)$(PREFIX)/share/gnome-shell/extensions/$(GNOME_EXT)/extension.js

# HDMI-CEC power, input and volume control for the built-in HDMI port (cec/README.md).
# Packages add a preset that enables aurora-cec-sleep.service.
install-cec:
	install -Dm755 cec/aurora-cec $(DESTDIR)$(PREFIX)/bin/aurora-cec
	install -Dm644 cec/aurora-cec@.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-cec@.service
	install -Dm644 cec/aurora-cec-sleep.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-cec-sleep.service
	install -Dm644 cec/70-aurora-cec.rules $(DESTDIR)$(LIBDIR)/udev/rules.d/70-aurora-cec.rules
	install -Dm644 cec/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-cec/README.md

# aurora-control: settings of this Mac, today the notch (control/README.md).
# Nothing to enable: the restore unit runs only after a choice was made.
install-control:
	install -Dm755 control/aurora-control $(DESTDIR)$(PREFIX)/bin/aurora-control
	install -Dm755 control/aurora-control-helper $(DESTDIR)$(PREFIX)/libexec/aurora/aurora-control-helper
	install -Dm644 control/org.aurorasilicon.control.policy $(DESTDIR)$(PREFIX)/share/polkit-1/actions/org.aurorasilicon.control.policy
	install -Dm644 control/aurora-control-restore.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-control-restore.service
	install -dm755 $(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants
	ln -sfn ../aurora-control-restore.service $(DESTDIR)$(LIBDIR)/systemd/system/multi-user.target.wants/aurora-control-restore.service
	install -Dm644 control/aurora-control-plasmalogin.conf $(DESTDIR)$(LIBDIR)/systemd/system/plasmalogin.service.d/zz-aurora-control.conf
	install -Dm644 control/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-control/README.md
	sed -i 's|/usr/libexec/aurora|$(PREFIX)/libexec/aurora|g' $(DESTDIR)$(PREFIX)/bin/aurora-control \
		$(DESTDIR)$(PREFIX)/share/polkit-1/actions/org.aurorasilicon.control.policy \
		$(DESTDIR)$(LIBDIR)/systemd/system/aurora-control-restore.service \
		$(DESTDIR)$(LIBDIR)/systemd/system/plasmalogin.service.d/zz-aurora-control.conf

# Memory defaults on Macs with 8 GB of memory (memory/README.md). Nothing to
# enable: zram0, tmpfiles-setup, and journald pull the units in, and their
# ConditionMemory=<=9G checks decide.
install-memory:
	install -Dm644 memory/zram-8gb.conf $(DESTDIR)$(LIBDIR)/aurora/zram-8gb.conf
	install -Dm644 memory/aurora-zram-8gb.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-zram-8gb.service
	install -Dm644 memory/aurora-zram-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/system/systemd-zram-setup@zram0.service.d/50-aurora-zram-8gb.conf
	install -Dm644 memory/mthp-8gb.conf $(DESTDIR)$(LIBDIR)/aurora/mthp-8gb.conf
	install -Dm644 memory/journald-8gb.conf $(DESTDIR)$(LIBDIR)/aurora/journald-8gb.conf
	install -Dm644 memory/aurora-mem-8gb.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-mem-8gb.service
	install -Dm644 memory/aurora-mem-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/system/systemd-tmpfiles-setup.service.d/50-aurora-mem-8gb.conf
	install -Dm644 memory/aurora-mem-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/system/systemd-journald.service.d/50-aurora-mem-8gb.conf
	install -Dm755 memory/50-aurora-mem-8gb $(DESTDIR)$(LIBDIR)/systemd/system-environment-generators/50-aurora-mem-8gb
	install -Dm755 memory/50-aurora-mem-8gb $(DESTDIR)$(LIBDIR)/systemd/user-environment-generators/50-aurora-mem-8gb
	install -Dm644 memory/aurora-indexer-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/user/kde-baloo.service.d/50-aurora-mem-8gb.conf
	install -Dm644 memory/aurora-indexer-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/user/localsearch-3.service.d/50-aurora-mem-8gb.conf
	install -Dm644 memory/aurora-indexer-8gb.conf $(DESTDIR)$(LIBDIR)/systemd/user/tracker-miner-fs-3.service.d/50-aurora-mem-8gb.conf
	install -Dm644 memory/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-memory/README.md

# Optional, not part of install or install-memory (arch-specific binary):
# Dynamic swapfile manager and macOS-style memory pressure daemon
# (memory/pager/README.md).
install-memory-pager:
	$(MAKE) -C memory/pager install DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" LIBDIR="$(LIBDIR)" SYSCONFDIR="$(SYSCONFDIR)"$(if $(BUILDDIR), BUILDDIR="$(BUILDDIR)")

# Optional, not part of install: Thunderbolt/USB4 NVIDIA eGPU bring-up and
# session environment selection (egpu/README.md). Packaged opt-in so default
# images without the NVIDIA stack do not blacklist nouveau.
install-egpu: install-nvidia-ngx-extract
	install -Dm755 egpu/aurora-nvidia-egpu-up $(DESTDIR)$(PREFIX)/libexec/aurora/aurora-nvidia-egpu-up
	install -Dm644 egpu/aurora-nvidia-egpu.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-nvidia-egpu.service
	sed -i 's|/usr/libexec/aurora|$(PREFIX)/libexec/aurora|g' $(DESTDIR)$(LIBDIR)/systemd/system/aurora-nvidia-egpu.service
	install -Dm644 egpu/aurora-nvidia-egpu.conf $(DESTDIR)$(LIBDIR)/modprobe.d/aurora-nvidia-egpu.conf
	install -Dm644 egpu/70-aurora-nvidia-egpu.rules $(DESTDIR)$(LIBDIR)/udev/rules.d/70-aurora-nvidia-egpu.rules
	install -Dm755 egpu/aurora-egpu-env-generator $(DESTDIR)$(LIBDIR)/systemd/user-environment-generators/60-aurora-egpu
	install -Dm644 egpu/aurora-egpu-profile.sh $(DESTDIR)$(SYSCONFDIR)/profile.d/aurora-egpu.sh
	install -Dm644 egpu/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-nvidia-egpu/README.md

# Optional, not part of install or install-egpu (arch-specific shared library):
# Vulkan ICD upload-shadow shim for NVIDIA Thunderbolt/USB4 eGPUs
# (egpu/upload-shadow/README.md).
install-egpu-upload-shadow:
	$(MAKE) -C egpu/upload-shadow install DESTDIR="$(DESTDIR)" PREFIX="$(PREFIX)" LIBDIR="$(LIBDIR)"$(if $(BUILDDIR), BUILDDIR="$(BUILDDIR)")

# NVIDIA x86_64 Wine NGX PE DLL extractor (tools/nvidia-ngx-extract/README.md):
# extracts DLSS/NGX Wine DLLs from the user's own matching NVIDIA x86_64 driver;
# no proprietary binaries are installed by make.
install-nvidia-ngx-extract:
	install -Dm755 tools/nvidia-ngx-extract/nvidia-ngx-extract $(DESTDIR)$(PREFIX)/bin/nvidia-ngx-extract
	install -Dm644 tools/nvidia-ngx-extract/README.md $(DESTDIR)$(PREFIX)/share/doc/nvidia-ngx-extract/README.md

# NVIDIA GP10x video firmware extractor (tools/nvidia-fw-extract/README.md): a tool
# the user runs against their own NVIDIA driver; no firmware is installed by make.
install-nvidia-fw-extract:
	install -Dm755 tools/nvidia-fw-extract/nvidia-fw-extract $(DESTDIR)$(PREFIX)/bin/nvidia-fw-extract
	install -Dm644 tools/nvidia-fw-extract/README.md $(DESTDIR)$(PREFIX)/share/doc/nvidia-fw-extract/README.md

# GameMode defaults (power/GAMEMODE.md): an administrator-level config that
# GameMode merges over its shipped one. Packages ship it as a config file.
install-gamemode:
	install -Dm644 power/gamemode.ini $(DESTDIR)$(SYSCONFDIR)/gamemode.ini
	install -Dm644 power/GAMEMODE.md $(DESTDIR)$(PREFIX)/share/doc/aurora-gamemode/GAMEMODE.md

# The secure boot path: aurora-secboot, its kernel-install plugin, the
# first-boot key adoption service and the default configuration (secboot/).
install-secboot:
	install -Dm755 secboot/aurora-secboot $(DESTDIR)$(PREFIX)/bin/aurora-secboot
	install -Dm755 secboot/aurora-dma-audit $(DESTDIR)$(PREFIX)/bin/aurora-dma-audit
	install -Dm755 secboot/92-aurora-secboot.install $(DESTDIR)$(LIBDIR)/kernel/install.d/92-aurora-secboot.install
	install -Dm644 secboot/aurora-secboot-adopt.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-secboot-adopt.service
	install -Dm644 secboot/boot-complete-readiness.conf $(DESTDIR)$(LIBDIR)/systemd/system/boot-complete.target.d/50-aurora-secboot.conf
	install -Dm644 secboot/secboot.conf $(DESTDIR)$(SYSCONFDIR)/aurora/secboot.conf
	install -Dm644 secboot/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-secboot/README.md
	install -Dm644 secboot/stage1-existing-install.md $(DESTDIR)$(PREFIX)/share/doc/aurora-secboot/stage1-existing-install.md
	install -Dm644 secboot/own-keys.md $(DESTDIR)$(PREFIX)/share/doc/aurora-secboot/own-keys.md
	install -dm700 $(DESTDIR)$(LOCALSTATEDIR)/lib/aurora/secboot

# Arch Linux ARM: build the UKI after mkinitcpio.
install-secboot-mkinitcpio:
	install -Dm755 secboot/aurora-secboot.initcpio-post $(DESTDIR)$(LIBDIR)/initcpio/post/aurora-secboot

# Verified read-only A/B dm-verity root + authenticated LUKS2 /var & /var/home.
install-verified-root:
	install -Dm755 secboot/verified-root/aurora-verified-root $(DESTDIR)$(PREFIX)/bin/aurora-verified-root
	install -Dm644 secboot/verified-root/aurora-verified-root-commit.service $(DESTDIR)$(LIBDIR)/systemd/system/aurora-verified-root-commit.service
	install -Dm644 secboot/verified-root/90-aurora-verified-root.preset $(DESTDIR)$(LIBDIR)/systemd/system-preset/90-aurora-verified-root.preset
	install -Dm644 secboot/verified-root/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-verified-root/README.md
	install -Dm755 secboot/verified-root/dracut/95aurora-verified-root/module-setup.sh $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/module-setup.sh
	install -Dm755 secboot/verified-root/dracut/95aurora-verified-root/aurora-verified-root-select $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-verified-root-select
	install -Dm755 secboot/verified-root/dracut/95aurora-verified-root/aurora-verified-root-verity $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-verified-root-verity
	install -Dm755 secboot/verified-root/dracut/95aurora-verified-root/aurora-verified-root-state $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-verified-root-state
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-verified-root-select.service $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-verified-root-select.service
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-verified-root-verify.service $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-verified-root-verify.service
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-precheck.conf $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-precheck.conf
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-sysroot.conf $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-sysroot.conf
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-unlock.conf $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-unlock.conf
	install -Dm644 secboot/verified-root/dracut/95aurora-verified-root/aurora-mounted.conf $(DESTDIR)$(LIBDIR)/dracut/modules.d/95aurora-verified-root/aurora-mounted.conf
	install -dm755 $(DESTDIR)$(SYSCONFDIR)/aurora/verified-root
	install -dm700 $(DESTDIR)$(LOCALSTATEDIR)/lib/aurora/verified-root

install-dracut:
	install -Dm755 dracut/97aurora-root/module-setup.sh $(DESTDIR)$(LIBDIR)/dracut/modules.d/97aurora-root/module-setup.sh

install-mkinitcpio:
	install -Dm644 mkinitcpio/aurora-root $(DESTDIR)$(LIBDIR)/initcpio/install/aurora-root

# Fedora only: label the first-boot programs as ordinary executables so that
# systemd starts them in an unconfined service domain (see selinux/).
selinux/aurora_firstboot.pp: selinux/aurora_firstboot.te selinux/aurora_firstboot.fc
	$(MAKE) -C selinux -f $(SELINUX_DEVEL) aurora_firstboot.pp

install-selinux: selinux/aurora_firstboot.pp
	install -Dm644 selinux/aurora_firstboot.pp $(DESTDIR)$(PREFIX)/share/selinux/packages/targeted/aurora_firstboot.pp

# Fedora only: keep the secure boot keys away from confined services.
selinux/aurora_secboot.pp: selinux/aurora_secboot.te selinux/aurora_secboot.fc
	$(MAKE) -C selinux -f $(SELINUX_DEVEL) aurora_secboot.pp

install-selinux-secboot: selinux/aurora_secboot.pp
	install -Dm644 selinux/aurora_secboot.pp $(DESTDIR)$(PREFIX)/share/selinux/packages/targeted/aurora_secboot.pp

# Optional lab tools. No changes to the default install or boot hooks.
.PHONY: install-attestation-client install-attestation-verifier
install-attestation-client:
	install -Dm755 attestation/aurora-quote $(DESTDIR)$(PREFIX)/bin/aurora-quote
	install -Dm755 attestation/aurora-attest-collect $(DESTDIR)$(PREFIX)/bin/aurora-attest-collect

install-attestation-verifier:
	install -Dm644 attestation/reference.py $(DESTDIR)$(LIBDIR)/aurora-attestation/reference.py
	install -Dm644 attestation/verifier.py $(DESTDIR)$(LIBDIR)/aurora-attestation/verifier.py
	install -Dm644 attestation/keylime_aurora_policy.py $(DESTDIR)$(LIBDIR)/aurora-attestation/keylime_aurora_policy.py
	install -Dm644 attestation/README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-attestation/README.md

# Explicit opt-in for the diagnostic and SEP CSR services. No change to the default install.
.PHONY: install-attestation-stage1
install-attestation-stage1: install-attestation-verifier
	install -Dm644 attestation/stage1_service.py $(DESTDIR)$(LIBDIR)/aurora-attestation/stage1_service.py
	install -Dm644 attestation/sep_csr_service.py $(DESTDIR)$(LIBDIR)/aurora-attestation/sep_csr_service.py
	install -d $(DESTDIR)$(LIBDIR)/aurora-attestation/sep_stage1
	install -m644 attestation/sep_stage1/__init__.py attestation/sep_stage1/manifest.py attestation/sep_stage1/verifier.py $(DESTDIR)$(LIBDIR)/aurora-attestation/sep_stage1/
