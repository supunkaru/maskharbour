# Contributing

1. Run `./setup.sh`.
2. Add a test that fails, using made-up data only.
3. Make the change, then run `pytest` and `ruff check .`.
4. If you changed a detection rule, run `python benchmarks/run.py --write` and commit the new results.

New log formats for `benchmarks/corpus.py` are very welcome. Score them **before** changing any rule and put that number in your pull request.
