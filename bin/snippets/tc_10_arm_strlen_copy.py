from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="10_arm_strlen_copy",
        profile_name="Memory-corruption focus",
        entry_candidates=["main"],
        target_candidates=["arm_vuln_copy"],
        avoid_candidates=[],
        buffer_name="arm_input",
        buffer_size=96,
        buffer_constraint="ASCII string",
    )
