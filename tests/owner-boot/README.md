# Signed UKI and verified root guest test

Run this optional test as a regular user on Fedora AArch64. It uses the
checkout's `aurora-secboot`, the public kernel image and matching modules.
QEMU starts at EDK II with a private variable store. The test uses software
emulation, temporary signing keys and image files under `/tmp`. It requires
no KVM, physical disk access, host mounts or firmware changes.

Use the tools required by `tests/secboot-roundtrip`, plus QEMU with
`uefi-vars-sysbus`, edk2-aarch64, python3-virt-firmware, dracut-install,
cpio, dosfstools, mtools, mkfs.ext4, veritysetup, dmsetup and kmod. The
kernel needs signed virtio-pci and dm-verity modules, virtio block support,
ext4 and EFI Secure Boot support. Allow 1.5 GiB of guest memory and space
for three temporary FAT images and a 48 MiB root filesystem.

From the Platform checkout, run

```sh
python3 -B tests/owner-boot/verify-efi-guest.py
```

To test a candidate before installation, verify the Fedora RPM signatures,
extract its kernel and modules into an empty directory and provide the
usual `lib` link to `usr/lib`. Pass `--modules-root DIR --release VERSION`.
The test uses `DIR/usr/lib/modules/VERSION/vmlinuz` and its matching module
index. For extracted dependencies use `--firmware-tools DIR` for the
python3-virt-firmware RPM root and `--veritysetup PATH` for the executable.

A successful run exercises three boots.

1. The owner-signed UKI embeds the SHA-256 root hash in its command line.
   The guest checks EFI Secure Boot, lockdown, module signing and the kexec
   setting. It reads every block through dm-verity before switching to the
   read-only ext4 root and confirming PID 1.
2. The same signed UKI receives an incomplete image with the original size
   and hash tree. The guest must report corruption before mounting it.
3. Firmware must reject the UKI signed by a different key. A timeout alone
   fails this check.

The test covers the EFI handoff and a disposable filesystem. Apple firmware,
Aura, U-Boot, the installed root, data migration and recovery are outside
its scope.
