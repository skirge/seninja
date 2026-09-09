from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="09_cmd_parser",
        profile_name="Parser/input-validation focus",
        entry_candidates=["main"],
        target_candidates=["admin_path", "parse_cmd"],
        avoid_candidates=["unknown"],
        buffer_name="cmd_arg",
        buffer_size=64,
        buffer_constraint="ASCII string",
    )
