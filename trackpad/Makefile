PREFIX ?= /usr
DESTDIR ?=
.PHONY: install
install:
	install -Dm755 aurora-trackpad-click $(DESTDIR)$(PREFIX)/libexec/aurora-trackpad-click
	install -Dm644 org.aurorasilicon.trackpad.policy $(DESTDIR)$(PREFIX)/share/polkit-1/actions/org.aurorasilicon.trackpad.policy
	install -Dm644 65-aurora-trackpad-level.rules $(DESTDIR)$(PREFIX)/lib/udev/rules.d/65-aurora-trackpad-level.rules
	install -Dm644 aurora-trackpad-restore.service $(DESTDIR)$(PREFIX)/lib/systemd/system/aurora-trackpad-restore.service
	install -dm755 $(DESTDIR)$(PREFIX)/lib/systemd/system/multi-user.target.wants
	ln -sf ../aurora-trackpad-restore.service $(DESTDIR)$(PREFIX)/lib/systemd/system/multi-user.target.wants/
	install -dm755 $(DESTDIR)/var/lib/aurora-trackpad $(DESTDIR)/etc/modprobe.d
