from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="06_oob_write_index",
        profile_name="Memory-corruption focus",
        entry_candidates=["main"],
        target_candidates=["vuln_oob_write"],
        avoid_candidates=[],
        buffer_name="idx_and_val",
        buffer_size=16,
        buffer_constraint="Alphanumeric string",
    )
