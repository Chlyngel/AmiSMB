TOOLCHAIN  ?= /Users/christianlyng/.gemini/antigravity/scratch/amiga-gcc/m68k-amigaos-gcc-16.2/bin
CC         := $(TOOLCHAIN)/m68k-amigaos-gcc
LHA        := $(TOOLCHAIN)/lha
HOST_CC    ?= cc

TARGET     := AmiSMB
ICON       := $(TARGET).info
ARCHIVE    := $(TARGET).lha
README     := $(TARGET).readme
BUILDDIR   := build

SRCS       := src/main.c src/config.c src/crypto_hash.c src/crypto_aes.c \
              src/ntlm.c src/smb2.c src/net_amiga.c src/handler.c src/gui.c
OBJS       := $(patsubst src/%.c,$(BUILDDIR)/%.o,$(SRCS))

CFLAGS     := -m68000 -O2 -noixemul -DAMIGA -Wall -Wextra -Wno-unused-parameter -Isrc
LDFLAGS    := -m68000 -noixemul -s

.PHONY: all clean icon lha test

all: $(TARGET) $(ICON) $(ARCHIVE)

$(BUILDDIR):
	mkdir -p $@

$(BUILDDIR)/%.o: src/%.c | $(BUILDDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) -o $@ $(OBJS) -lamiga

$(ICON): tools/make_icon.py
	python3 tools/make_icon.py $(ICON)

icon: $(ICON)

$(ARCHIVE): $(TARGET) $(ICON) $(README) tools/make_icon.py | $(BUILDDIR)
	rm -rf $(BUILDDIR)/pkg && mkdir -p $(BUILDDIR)/pkg/AmiSMB
	python3 tools/make_icon.py --drawer $(BUILDDIR)/pkg/AmiSMB.info
	cp $(TARGET) $(ICON) $(README) $(BUILDDIR)/pkg/AmiSMB/
	cd $(BUILDDIR)/pkg && $(LHA) co5g1 --ignore-mac-files ../../$(ARCHIVE) \
		AmiSMB.info AmiSMB/$(TARGET) AmiSMB/$(ICON) AmiSMB/$(README)

lha: $(ARCHIVE)

test:
	$(HOST_CC) -O2 -Wall -Wextra -Isrc -o $(BUILDDIR)/test_amismb \
		tests/test_amismb.c tests/net_posix.c \
		src/config.c src/crypto_hash.c src/crypto_aes.c src/ntlm.c src/smb2.c
	./$(BUILDDIR)/test_amismb
	python3 tests/test_smb_mock.py ./$(BUILDDIR)/test_amismb

clean:
	rm -rf $(BUILDDIR) $(TARGET) $(ICON) $(ARCHIVE)
