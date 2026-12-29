# Contributing

Reports of false positives and missed cases are the most useful contribution. Include the smallest workflow that shows the problem, with secrets and internal names removed.

## Changing a rule

1. Edit `scripts/audit_workflows.py`. Keep it to the Python 3.9+ standard library, with no network calls, no subprocesses and no file writes.
2. Add a test to `tests/test_scripts.py` for what the rule should catch, and one for similar code it should leave alone.
3. Update the rule's entry in `references/rule-catalog.md`.
4. Run the tests:

   ```bash
   python3 -B tests/test_scripts.py
   ```

Then open a pull request. The `test` check has to pass before it can merge.
