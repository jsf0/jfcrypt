# jfcrypt -- portable Makefile (works with GNU make and BSD make).
#
# Usage:
#     make                    # build release binary
#     make test               # run test suite
#     make install            # install to $(PREFIX) (default /usr/local)
#     make uninstall          # remove installed files
#     make clean              # remove build artifacts
#
# Standard variables (override on the command line):
#     PREFIX=/usr/local       install root
#     DESTDIR=                staged-install root (for packagers)
#     BINDIR=$(PREFIX)/bin
#     MANDIR=$(PREFIX)/share/man/man1
#     DOCDIR=$(PREFIX)/share/doc/jfcrypt
#     BASHCOMPDIR=$(PREFIX)/share/bash-completion/completions
#     ZSHCOMPDIR=$(PREFIX)/share/zsh/site-functions
#     FISHCOMPDIR=$(PREFIX)/share/fish/vendor_completions.d
#
# Example (stage into a package root):
#     make DESTDIR=/tmp/pkg PREFIX=/usr install

PREFIX      ?= /usr/local
BINDIR      ?= $(PREFIX)/bin
MANDIR      ?= $(PREFIX)/share/man/man1
DOCDIR      ?= $(PREFIX)/share/doc/jfcrypt
BASHCOMPDIR ?= $(PREFIX)/share/bash-completion/completions
ZSHCOMPDIR  ?= $(PREFIX)/share/zsh/site-functions
FISHCOMPDIR ?= $(PREFIX)/share/fish/vendor_completions.d

CARGO       ?= cargo
INSTALL     ?= install
STRIP       ?= strip

BIN         = target/release/jfcrypt
MAN1        = jfcrypt.1

all: build

build: $(BIN)

$(BIN):
	$(CARGO) build --release --locked

# Generate the man page and completion scripts from the built binary.
$(MAN1): $(BIN)
	./$(BIN) --man > $(MAN1)

bash-completion: $(BIN)
	./$(BIN) --completions bash > jfcrypt.bash

zsh-completion: $(BIN)
	./$(BIN) --completions zsh > _jfcrypt

fish-completion: $(BIN)
	./$(BIN) --completions fish > jfcrypt.fish

completions: bash-completion zsh-completion fish-completion

test:
	$(CARGO) test --release --locked

check:
	$(CARGO) fmt --check
	$(CARGO) clippy --all-targets --locked -- -D warnings

fmt:
	$(CARGO) fmt

install: $(BIN) $(MAN1) completions
	$(INSTALL) -d $(DESTDIR)$(BINDIR)
	$(INSTALL) -d $(DESTDIR)$(MANDIR)
	$(INSTALL) -d $(DESTDIR)$(DOCDIR)
	$(INSTALL) -d $(DESTDIR)$(BASHCOMPDIR)
	$(INSTALL) -d $(DESTDIR)$(ZSHCOMPDIR)
	$(INSTALL) -d $(DESTDIR)$(FISHCOMPDIR)
	$(INSTALL) -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/jfcrypt
	-$(STRIP) $(DESTDIR)$(BINDIR)/jfcrypt
	$(INSTALL) -m 0644 $(MAN1) $(DESTDIR)$(MANDIR)/$(MAN1)
	$(INSTALL) -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md
	$(INSTALL) -m 0644 LICENSE $(DESTDIR)$(DOCDIR)/LICENSE
	$(INSTALL) -m 0644 jfcrypt.bash $(DESTDIR)$(BASHCOMPDIR)/jfcrypt
	$(INSTALL) -m 0644 _jfcrypt $(DESTDIR)$(ZSHCOMPDIR)/_jfcrypt
	$(INSTALL) -m 0644 jfcrypt.fish $(DESTDIR)$(FISHCOMPDIR)/jfcrypt.fish

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/jfcrypt
	rm -f $(DESTDIR)$(MANDIR)/$(MAN1)
	rm -f $(DESTDIR)$(DOCDIR)/README.md
	rm -f $(DESTDIR)$(DOCDIR)/LICENSE
	rm -f $(DESTDIR)$(BASHCOMPDIR)/jfcrypt
	rm -f $(DESTDIR)$(ZSHCOMPDIR)/_jfcrypt
	rm -f $(DESTDIR)$(FISHCOMPDIR)/jfcrypt.fish
	-rmdir $(DESTDIR)$(DOCDIR) 2>/dev/null || true

clean:
	$(CARGO) clean
	rm -f $(MAN1) jfcrypt.bash _jfcrypt jfcrypt.fish

distclean: clean

# Always invoke Cargo for the binary target. Cargo performs the real source
# freshness check; letting make treat an existing binary as up to date can
# silently install a stale executable after source files change.
.PHONY: all build test check fmt install uninstall clean distclean \
        completions bash-completion zsh-completion fish-completion $(BIN)
