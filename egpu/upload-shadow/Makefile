PREFIX ?= /usr
DESTDIR ?=
LIBDIR ?= $(PREFIX)/lib
BUILDDIR ?= .
CC ?= cc
CFLAGS ?= -O3 -Wall -Wextra -Werror
LDFLAGS ?=
LDLIBS ?= -ldl -lpthread

# When cross-compiling against host-installed arch-independent vulkan-headers,
# fall back to /usr/include after the target sysroot so cross libc and kernel
# headers keep precedence.
VULKAN_CFLAGS ?= $(shell if printf "#include <vulkan/vulkan.h>\n" | $(CC) -E -xc - >/dev/null 2>&1; then :; elif [ -f /usr/include/vulkan/vulkan.h ]; then printf "%s" "-idirafter /usr/include"; fi)

SO := $(BUILDDIR)/libvk_egpu_upload_shadow.so
JSON := $(BUILDDIR)/nvidia_egpu_shadow_icd.json

.PHONY: all install clean

all: $(SO) $(JSON)

$(SO): vk_egpu_upload_shadow.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -shared -fPIC $(VULKAN_CFLAGS) $(LDFLAGS) $< -o $@ $(LDLIBS)

$(JSON): nvidia_egpu_shadow_icd.json.in
	@mkdir -p $(dir $@)
	sed "s|@LIBRARY_PATH@|$(LIBDIR)/libvk_egpu_upload_shadow.so|g" $< > $@

install: $(SO) $(JSON)
	install -Dm755 $(SO) $(DESTDIR)$(LIBDIR)/libvk_egpu_upload_shadow.so
	install -Dm644 $(JSON) $(DESTDIR)$(PREFIX)/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json
	sed -i "s|\"library_path\":[[:space:]]*\"[^\"]*\"|\"library_path\": \"$(LIBDIR)/libvk_egpu_upload_shadow.so\"|" \
		$(DESTDIR)$(PREFIX)/share/aurora-egpu-upload-shadow/nvidia_egpu_shadow_icd.json
	install -Dm644 README.md $(DESTDIR)$(PREFIX)/share/doc/aurora-egpu-upload-shadow/README.md

clean:
	rm -f $(SO) $(JSON)
