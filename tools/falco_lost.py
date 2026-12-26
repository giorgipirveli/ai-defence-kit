"""When is a loss of Falco big enough for an alert? Falco reports: "syscall event drop", n_drops lost events of n_evts in one second. With "threshold: 0", as this kit asks for, it reports every small loss too.
build_wazuh5.py and build_splunk.py take this pattern, so both products decide in the same way. tests/test_falco_lost.py compares it with real arithmetic.

An alert needs BOTH: 1,000 lost events or more, and about a tenth of all events. It always comes from 10% on, and never below 5%.
Why a pattern and not a division: the numbers are text in the log of Falco, and a decoder of Wazuh 5.0.0 has no tested way to calculate with text. The pattern compares the number of digits and the first digit."""
FALCO_DROP = "Falco internal: syscall event drop"  # Falco writes this name of a rule itself
_N = "[0-9]"
# as many digits as the number of all events, or one digit fewer and a first digit that is not smaller
LOST = "^lost (" + "|".join([f"{_N}{{{n}}} of {_N}{{{n}}}" for n in range(4, 10)] + [f"({'|'.join(f'[{d}-9]{_N}{{{n - 2}}} of {d}{_N}{{{n - 1}}}' for d in range(1, 9))}|9{_N}{{{n - 2}}} of 9{_N}{{{n - 1}}})" for n in range(5, 10)]) + ")$"
