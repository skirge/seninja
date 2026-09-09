from .common_setup import apply_testcase

def setup():
    apply_testcase(
        testcase_name="08_double_free",
        profile_name="Fast triage (speed-first)",
        entry_candidates=["main"],
        target_candidates=["vuln_double_free"],
        avoid_candidates=[],
        buffer_name="df_arg",
        buffer_size=8,
        buffer_constraint="Alphanumeric string",
    )
