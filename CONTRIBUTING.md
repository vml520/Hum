# Contributing

Issues and pull requests are welcome. Report security problems privately, as [SECURITY.md](SECURITY.md) describes, never in a public issue.

```sh
pip install -e ".[test]"
pytest
```

`tests/test_docs.py` checks the rules below that a machine can check, so documentation that drifts from the code fails the build.

## Documentation rules

**One home for each fact.** Other places summarize it in a line and link to it.

| Document | Holds |
|---|---|
| README.md | What Hum is, how to use it, the roadmap in brief |
| SPEC.md | The protocol (messages, key schedule, rules), what each release added (§8) and the detailed roadmap (§12) |
| SECURITY.md | Threat model, what each release provides and doesn't, operating advice, how to report a vulnerability |
| Code comments | What the code does, and why when that isn't obvious, with a pointer to SPEC for anything more |

1. **Every claim can be checked** against the code or a test.
   - "Tested" means a test in `tests/` attacks it.
   - Otherwise write "by construction", "planned (vX.Y)" or "not yet available".
2. **Future work names its roadmap version**, as in "planned (vX.Y)". Never write "later", "soon", or a bare "planned".
   - If an item moves on the roadmap, every mention of it moves too.
3. **Versions belong in a few places only:**
   - `pyproject.toml` and `hum/__init__.py`
   - the SPEC header, and the "(current)" marker in the SPEC and README roadmaps
   - the README status line and the SECURITY.md headings

   Put no version anywhere else that the release checklist doesn't update, such as the GitHub description.
4. **Commands and examples work as written.**
   - Copy commands from a real run and the outputs from what it printed.
   - Every `hum` command and option, and every Python name, must exist.
5. **Describe other people's standards and products accurately.**
   - Cite the RFC section.
   - Say what a protocol is: LoRaWAN is a radio network, not a UDP protocol.
   - Before naming software that supports a feature, confirm in that software's documentation that it does.
6. **Use the project's terms:**
   - Target; device (Source in protocol text)
   - bundle: what an operator hands out
   - token: the secret inside a bundle
   - winding, fork
   - Sign-off, Checkpoint Token
   - history certificate
7. **Links:**
   - Use relative links for files in this repository.
   - Write section anchors the way GitHub makes them (`SPEC.md#12-roadmap`).
   - Check external links before each release.
8. **No personal contact details.** Vulnerability reports go through GitHub's private reporting.

## Code comment rules

1. **A module docstring is a summary.** In ten lines or fewer, say what the module is for and point to the SPEC section with the details. Don't restate the spec.
2. **A function or class docstring** says what it does, returns or raises, when the name doesn't. Four lines or fewer.
3. **Inline comments say why**, such as a non-obvious reason or a security consequence, not what the next line does.
4. **No history in comments.** The exception is a comment that explains compatibility code, such as "v0.1 ledgers have no Merkle tree yet".
5. **Change comments with the code**, in the same commit.
   - Delete code that nothing uses; don't comment it out.
   - Define each value once, so docs and help text can't disagree.

## Before a release

- [ ] Set the version in `pyproject.toml` and `hum/__init__.py`; `pytest` then lists every document that still needs it.
- [ ] Mark what shipped in SPEC §8 and §12, the README roadmap, and SECURITY.md's "provides" and "limitations" lists.
- [ ] Search the documents and code for the new version and for "planned", and update what is now done.
- [ ] Run the README quick start and `python examples/demo.py`, and compare the output with the README.
- [ ] Check that external links still resolve:
  ```sh
  grep -ohE 'https?://[^ )>`"]+' *.md | grep -v '//127\.0\.0\.1' | sort -u | xargs -n1 curl -s -o /dev/null -L -w '%{http_code} %{url_effective}\n'
  ```
- [ ] Make sure CI passes on every platform and Python version.
