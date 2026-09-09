from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="01_stack_overflow",
        profile_name="Memory-corruption focus",
        entry_candidates=["main"],
        target_candidates=["vuln_copy"],
        avoid_candidates=[],
        buffer_name="arg1",
        buffer_size=96,
        buffer_constraint="ASCII string",
    )
