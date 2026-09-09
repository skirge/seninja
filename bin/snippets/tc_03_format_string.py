from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="03_format_string",
        profile_name="Parser/input-validation focus",
        entry_candidates=["main"],
        target_candidates=["vuln_format"],
        avoid_candidates=[],
        buffer_name="fmt_input",
        buffer_size=128,
        buffer_constraint="ASCII string",
    )
