# etc/mbedtls.mk -- the Mbed TLS that shiba links, built from the pinned release.
#
# make mbedtls            ask, download, verify, build and install
# MBED_DOWNLOAD_CONFIRM=1 bypasses the question, for unattended builds
# make mbedtls-clean      drop the build and the install, keep archive
# make mbedtls-distclean  drop everything this file creates
#
# shiba and `make -f etc/dev.mk test` link this; run `make mbedtls` first. The
# test recipe also uses the openssl CLI for its local TLS server.

MBEDTLS_VERSION  = 4.3.0
MBEDTLS_SHA256   = 1c87cba094cb40f097ebe0eba440a74939b71dab4e1d0d566bc90749ff381d18

MBEDTLS_URL      = https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-$(MBEDTLS_VERSION)/mbedtls-$(MBEDTLS_VERSION).tar.bz2
MBEDTLS_DIR      = third_party
MBEDTLS_ARCHIVE  = $(MBEDTLS_DIR)/mbedtls-$(MBEDTLS_VERSION).tar.bz2
MBEDTLS_SOURCE   = $(MBEDTLS_DIR)/mbedtls-$(MBEDTLS_VERSION)
MBEDTLS_BUILD    = $(MBEDTLS_SOURCE)-build
MBEDTLS_PREFIX   = $(MBEDTLS_SOURCE)-install

MBEDTLS_DEP      = $(MBEDTLS_PREFIX)/lib/libmbedtls.a
MBEDTLS_CPPFLAGS = -I$(MBEDTLS_PREFIX)/include
# in this order: mbedtls needs mbedx509, both need mbedcrypto, and mbedcrypto
# needs tf-psa-crypto
MBEDTLS_LIBS     = $(MBEDTLS_DEP) \
                   $(MBEDTLS_PREFIX)/lib/libmbedx509.a \
                   $(MBEDTLS_PREFIX)/lib/libmbedcrypto.a \
                   $(MBEDTLS_PREFIX)/lib/libtfpsacrypto.a

MBEDTLS_BUILD_TYPE = Release

.PHONY: mbedtls mbedtls-clean mbedtls-distclean

mbedtls: $(MBEDTLS_DEP)

# The question is asked before the download, not after the verification,
# because what is being agreed to is fetching a third-party release at all. A
# digest checked afterwards cannot vouch for the answer it was given to: it
# lives in the same file as the URL, so whoever can point the URL elsewhere can
# move the digest with it. The machine therefore states both and a person
# decides; MBED_DOWNLOAD_CONFIRM=1 opts out of the question for an unattended
# build, where the caller takes responsibility for the URL and the digest.
# Without it, no terminal, anything but "yes", and it stops -- with nothing
# fetched.
#
# The digest still does its own work: the download lands in .tmp and is renamed
# only once it matches, so a truncated, substituted or tampered transfer is
# never mistaken for the archive, and an archive already on disk is not a
# question at all.
$(MBEDTLS_ARCHIVE):
	@mkdir -p $(MBEDTLS_DIR)
	@if [ '$(MBED_DOWNLOAD_CONFIRM)' = 1 ]; then \
		echo "mbedtls: MBED_DOWNLOAD_CONFIRM=1, skipping the download question"; \
	else \
		if ! printf '%s\n' \
			'Download and build this archive?' \
			'  $(MBEDTLS_ARCHIVE)' \
			'  from $(MBEDTLS_URL)' \
			'  sha256 $(MBEDTLS_SHA256)' \
			'Type "yes" to accept: ' 2>/dev/null >/dev/tty \
		   || ! IFS= read -r answer 2>/dev/null </dev/tty; then \
			echo 'mbedtls: no terminal to accept the download on; run make from one' >&2; \
			exit 1; \
		fi; \
		case "$$answer" in \
		[Yy][Ee][Ss]) ;; \
		*) echo 'mbedtls: not accepted, nothing downloaded' >&2; exit 1 ;; \
		esac; \
	fi; \
	echo "mbedtls: downloading $(MBEDTLS_URL)"; \
	if command -v curl >/dev/null 2>&1; then \
		curl --fail --location --silent --show-error --retry 3 \
			--output $@.tmp $(MBEDTLS_URL); \
	elif command -v wget >/dev/null 2>&1; then \
		wget --quiet --output-document=$@.tmp $(MBEDTLS_URL); \
	else \
		echo "mbedtls: needs curl or wget to download the archive" >&2; exit 1; \
	fi || { rm -f $@.tmp; echo 'mbedtls: download failed' >&2; exit 1; }; \
	if command -v sha256sum >/dev/null 2>&1; then \
		got=$$(sha256sum $@.tmp | cut -d ' ' -f 1); \
	elif command -v shasum >/dev/null 2>&1; then \
		got=$$(shasum -a 256 $@.tmp | cut -d ' ' -f 1); \
	elif command -v openssl >/dev/null 2>&1; then \
		got=$$(openssl dgst -sha256 $@.tmp | awk '{ print $$NF }'); \
	else \
		rm -f $@.tmp; \
		echo "mbedtls: needs sha256sum, shasum or openssl to verify the archive" >&2; \
		exit 1; \
	fi; \
	if [ "$$got" != "$(MBEDTLS_SHA256)" ]; then \
		rm -f $@.tmp; \
		echo "mbedtls: $(MBEDTLS_URL) is not the pinned archive" >&2; \
		echo "  pinned:     $(MBEDTLS_SHA256)" >&2; \
		echo "  downloaded: $$got" >&2; \
		exit 1; \
	fi; \
	mv $@.tmp $@

$(MBEDTLS_SOURCE)/.extracted: $(MBEDTLS_ARCHIVE)
	@echo "mbedtls: extracting $(MBEDTLS_ARCHIVE)"
	@mkdir -p $(MBEDTLS_SOURCE)
	@tar -xjf $(MBEDTLS_ARCHIVE) -C $(MBEDTLS_SOURCE) --strip-components=1
	@touch $@

# "Minimal" is about the products, not the configuration: no programs, no
# tests, no shared objects, Release code, and the shipped mbedtls_config.h
# whole. Trimming algorithms out of that file would buy a little size and cost
# the x509, PEM and entropy the transport needs, so a build that wants a
# narrower set passes MBEDTLS_CONFIG_FILE through $(MBEDTLS_CPPFLAGS) instead
# of this file second-guessing it.
#
# CMake's GNUInstallDirs picks lib64 on some distros; pin lib so the paths
# below are the same everywhere.
# CMake's configure, build and install each narrate hundreds of lines about a
# library shiba only links, so each step keeps its own log and prints it only
# when that step fails, where the log is the whole point anyway.
$(MBEDTLS_DEP): $(MBEDTLS_SOURCE)/.extracted
	@command -v cmake >/dev/null 2>&1 || { echo "mbedtls: needs cmake" >&2; exit 1; }
	@mkdir -p $(MBEDTLS_BUILD)
	@step() { \
		name=$$1; shift; \
		echo "mbedtls: $$name"; \
		"$$@" >$(MBEDTLS_BUILD)/$$name.log 2>&1 \
		|| { echo "mbedtls: $$name failed, $(MBEDTLS_BUILD)/$$name.log:" >&2; \
		     cat $(MBEDTLS_BUILD)/$$name.log >&2; exit 1; }; \
	}; \
	step configure cmake -S $(MBEDTLS_SOURCE) -B $(MBEDTLS_BUILD) \
		-DCMAKE_BUILD_TYPE=$(MBEDTLS_BUILD_TYPE) \
		-DCMAKE_C_COMPILER=$(CC) \
		-DCMAKE_INSTALL_PREFIX=$(abspath $(MBEDTLS_PREFIX)) \
		-DCMAKE_INSTALL_LIBDIR=lib \
		-DENABLE_PROGRAMS=OFF \
		-DENABLE_TESTING=OFF \
		-DUSE_STATIC_MBEDTLS_LIBRARY=ON \
		-DUSE_SHARED_MBEDTLS_LIBRARY=OFF; \
	step build cmake --build $(MBEDTLS_BUILD) --parallel; \
	step install cmake --install $(MBEDTLS_BUILD)

# the archive is the download and the question, so only distclean drops it
mbedtls-clean:
	rm -rf $(MBEDTLS_BUILD) $(MBEDTLS_PREFIX)

mbedtls-distclean: mbedtls-clean
	rm -rf $(MBEDTLS_SOURCE) $(MBEDTLS_ARCHIVE) $(MBEDTLS_ARCHIVE).tmp
