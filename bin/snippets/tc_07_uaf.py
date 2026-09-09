from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="07_uaf",
        profile_name="Memory-corruption focus",
        entry_candidates=["main"],
        target_candidates=["vuln_uaf"],
        avoid_candidates=[],
        buffer_name="uaf_arg",
        buffer_size=64,
        buffer_constraint="ASCII string",
    )
