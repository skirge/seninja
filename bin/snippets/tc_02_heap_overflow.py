from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="02_heap_overflow",
        profile_name="Memory-corruption focus",
        entry_candidates=["main"],
        target_candidates=["vuln_heap"],
        avoid_candidates=[],
        buffer_name="arg1",
        buffer_size=96,
        buffer_constraint="ASCII string",
    )
