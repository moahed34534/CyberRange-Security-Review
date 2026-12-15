\# Running the tests



\## Setup



```

python -m venv .venv

.venv\\Scripts\\activate

pip install -r requirements.txt

```



On Linux / macOS, activate with `source .venv/bin/activate` instead.



\## Run all tests (single command)



```

pytest -q

```



CI (`.github/workflows/tests.yml`) runs this same command on every push and pull request.



\## Conventions



\- One test file per finding, named `tests/test\_ID\_behavior.py`.

\- Each regression test must fail on the vulnerable code and pass after the fix.

\- Shared fixtures and helpers live in `tests/conftest.py`. Only Member 4 changes them; everyone else requests changes from Member 4.

