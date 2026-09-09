CC ?= gcc
ARM_CC ?= arm-linux-gnueabihf-gcc
CFLAGS ?= -O0 -g -fno-stack-protector -z execstack -no-pie -Wall -Wextra
SRC_DIR := src
BUILD_DIR := build

NATIVE_CASES := \
	01_stack_overflow \
	02_heap_overflow \
	03_format_string \
	04_integer_overflow_alloc \
	05_oob_read \
	06_oob_write_index \
	07_uaf \
	08_double_free \
	09_cmd_parser

ARM_CASE := 10_arm_strlen_copy
ARM_OUT := $(BUILD_DIR)/$(ARM_CASE)_arm

.PHONY: all native arm clean list

all: native arm

native: $(addprefix $(BUILD_DIR)/,$(NATIVE_CASES))

arm:
	@mkdir -p $(BUILD_DIR)
	@if command -v $(ARM_CC) >/dev/null 2>&1; then \
		echo "[ARM] building $(ARM_OUT) with $(ARM_CC)"; \
		$(ARM_CC) $(CFLAGS) -o $(ARM_OUT) $(SRC_DIR)/$(ARM_CASE).c; \
	else \
		echo "[ARM] skipped: $(ARM_CC) not found"; \
		echo "[ARM] source is still available at $(SRC_DIR)/$(ARM_CASE).c"; \
	fi

$(BUILD_DIR)/%: $(SRC_DIR)/%.c
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -o $@ $<

list:
	@echo "Native testcases:" $(NATIVE_CASES)
	@echo "ARM testcase:" $(ARM_CASE)

clean:
	rm -rf $(BUILD_DIR)
