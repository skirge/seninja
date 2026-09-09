# SENinja Binary Testcases

This folder contains quick testcase programs for exercising SENinja workflows.

## Layout
- src/: C testcase sources.
- build/: compiled binaries.
- snippets/: Python setup snippets (one per testcase) for Binary Ninja console.

## Build
From this folder:

- make native
- make arm
- make all

Notes:
- Native binaries are built with gcc.
- ARM build is attempted with arm-linux-gnueabihf-gcc and skipped if unavailable.

## Running snippets in Binary Ninja
1. Open a testcase binary from build/ in Binary Ninja.
2. Open Python console and run:

   from bin.snippets import tc_01_stack_overflow
   tc_01_stack_overflow.setup()

3. Repeat with the matching snippet for each testcase.

Available snippet modules:
- tc_01_stack_overflow
- tc_02_heap_overflow
- tc_03_format_string
- tc_04_integer_overflow_alloc
- tc_05_oob_read
- tc_06_oob_write_index
- tc_07_uaf
- tc_08_double_free
- tc_09_cmd_parser
- tc_10_arm_strlen_copy
