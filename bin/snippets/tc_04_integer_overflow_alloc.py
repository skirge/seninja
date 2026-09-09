from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="04_integer_overflow_alloc",
        profile_name="Fast triage (speed-first)",
        entry_candidates=["main"],
        target_candidates=["vuln_int_overflow"],
        avoid_candidates=[],
        buffer_name="argv_payload",
        buffer_size=128,
        buffer_constraint="Alphanumeric string",
    )
