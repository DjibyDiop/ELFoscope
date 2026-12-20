CC      ?= gcc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic -Iinclude
LDFLAGS ?=

BUILD_DIR := build

CORE_SRCS := \
	src/elf_error.c \
	src/elf_reader.c \
	src/elf_header.c \
	src/elf_program.c \
	src/elf_section.c \
	src/elf_symbol.c \
	src/elf_validate.c \
	src/elf_audit.c \
	src/elf_link.c

TUI_SRCS := \
	src/term_posix.c \
	src/term_win32.c \
	src/tui_input.c \
	src/tui_render.c \
	src/tui_app.c

CORE_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(CORE_SRCS))
TUI_OBJS  := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(TUI_SRCS))
CLI_OBJ   := $(BUILD_DIR)/main.o
BIN       := $(BUILD_DIR)/elfoscope

.PHONY: all clean test gcc clang example

all: $(BIN)

$(BUILD_DIR):
	@mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/%.c include/elfoscope.h include/elfo_term.h include/elfo_tui.h | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BIN): $(CORE_OBJS) $(TUI_OBJS) $(CLI_OBJ)
	$(CC) $(CFLAGS) $(CORE_OBJS) $(TUI_OBJS) $(CLI_OBJ) -o $@ $(LDFLAGS)

example: $(CORE_OBJS) examples/sample_inspect.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) examples/sample_inspect.c -o $(BUILD_DIR)/example_inspect $(LDFLAGS)

$(BUILD_DIR)/test_header: $(CORE_OBJS) tests/test_header.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_header.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_program: $(CORE_OBJS) tests/test_program.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_program.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_validate: $(CORE_OBJS) tests/test_validate.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_validate.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_section: $(CORE_OBJS) tests/test_section.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_section.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_symbol: $(CORE_OBJS) tests/test_symbol.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_symbol.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_tui: $(CORE_OBJS) $(TUI_OBJS) tests/test_tui.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) $(TUI_OBJS) tests/test_tui.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_audit: $(CORE_OBJS) tests/test_audit.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_audit.c -o $@ $(LDFLAGS)

$(BUILD_DIR)/test_link: $(CORE_OBJS) tests/test_link.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(CORE_OBJS) tests/test_link.c -o $@ $(LDFLAGS)

test: $(BIN) example $(BUILD_DIR)/test_header $(BUILD_DIR)/test_program $(BUILD_DIR)/test_section $(BUILD_DIR)/test_symbol $(BUILD_DIR)/test_validate $(BUILD_DIR)/test_audit $(BUILD_DIR)/test_link $(BUILD_DIR)/test_tui
	bash tests/run_tests.sh "$(CC)" "$(BUILD_DIR)"

gcc:
	$(MAKE) clean
	$(MAKE) CC=gcc test

clang:
	$(MAKE) clean
	$(MAKE) CC=clang test

clean:
	rm -rf $(BUILD_DIR)
