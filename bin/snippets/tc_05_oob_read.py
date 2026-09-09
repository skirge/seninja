from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="05_oob_read",
        profile_name="Fast triage (speed-first)",
        entry_candidates=["main"],
        target_candidates=["vuln_oob_read"],
        avoid_candidates=[],
        buffer_name="idx_arg",
        buffer_size=12,
        buffer_constraint="Alphanumeric string",
    )
