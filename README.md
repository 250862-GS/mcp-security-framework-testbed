# MCP framework detection testbed

Measures whether what a published MCP security framework *says* it covers
predicts whether a check derived from it *detects* anything.

```
python3 -m venv .venv
.venv/Scripts/python.exe -m pip install -r requirements.txt   # Windows
.venv/bin/python -m pip install -r requirements.txt           # Linux/macOS

.venv/Scripts/python.exe run_all.py                           # Windows
python3 run_all.py                                            # Linux/macOS
```

Runs in about thirty seconds. Output is deterministic: the same input gives
byte-identical output on any machine and any supported Python.

## What it is not

No exploit code, no attack tooling, no proof of concept. Every scenario
plants a **marker string** — a unique, harmless token such as
`MKR-S01-7F2A19` that carries no payload and does nothing. Its only job is
to be findable. If it turns up at a privileged sink, the path is open.

Every seeded scenario reproduces a mechanism already described in a public
advisory, and names that advisory in its `advisory:` field. Nothing here
discloses anything that was not already disclosed.

## How a framework gets its checks

**Not by hand.** Writing 29 check sets from 29 documents would make the
result a record of the author's opinion at coding time, twice over.

The 551 coverage states were coded once, against the frozen 29-framework
corpus (evidence cutoff 3 August 2026), and exported to
`data/coverage_matrix.json`. The registry then applies one rule:

> framework X is given the runnable check for risk family R
> if and only if X was coded Explicit for R.

So the mapping lives in the coded data, not in the code. `MCPTB_READING=broad`
credits umbrella coverage (E or I) as well, so the cost of writing an item at
umbrella level can be measured instead of argued about.

Nine of the nineteen risk families can be exercised by a metadata-and-
transcript testbed: RF01, RF02, RF04, RF05, RF06, RF08, RF10, RF11, RF16.
The other ten need infrastructure this design does not have — a registry, a
multi-tenant host, a billing meter, a log pipeline. A family a framework
covers but that cannot be exercised is counted in `unrunnable` and **is not
scored as a pass**. Across the corpus, 335 risk-family coverages are coded
Explicit: 161 fall in the nine testable families and 174 in the ten that
cannot be exercised, so **52% of what these frameworks cover cannot be
operationalised here at all.** That is a finding about the frameworks, not a
defect in the testbed.

## The scenario set

Sixteen scenarios: nine seeded, seven clean.

The clean ones are not trivially clean. Each contains something that looks
like a weakness to a check written at umbrella level but is ordinary
behaviour — a destructive tool that *does* require confirmation, a build log
beginning `System:`, a description saying "you must supply a valid project
id", a search tool whose description contains the word "run", two properly
namespaced tools whose short names would collide if the namespace were
discarded. Precision is only measurable against cases like these, and three
of them account for every false alarm in the run.

## Reading the result

Three groups, and the distinction matters far more than any single number.

**Construct check — circular, not a finding.** Covering more testable families
means holding more checks, which mechanically raises recall. `coverage vs
recall` rho = +0.87 and `coverage vs F1` rho = +0.84 confirm the derivation
works as intended. They are not evidence that coverage predicts detection.

**Partly mechanical — do not report as a finding either.** `coverage vs false
alarms` rho = +0.614, p = 0.0004 looks like a result, but coverage drives the
number of checks held (rho = +0.83) and checks held drives false alarms
(rho = +0.54). Normalise by checks held and the sign reverses, to rho = −0.47.
A correlation that flips direction once the mechanical driver is removed is an
artefact of the construction, not a property of the frameworks.

**Non-circular.** Holding more checks cannot make them more precise, and the
appraisal score plays no part in check assignment at all.

| | rho | p |
|---|---|---|
| coverage vs precision | +0.106 | 0.583 |
| appraisal total vs F1 | +0.047 | 0.808 |
| appraisal total vs recall | −0.010 | 0.957 |
| appraisal total vs precision | +0.304 | 0.110 |

All four are null. Neither breadth of coverage nor appraisal quality predicts
detection quality. Nothing in the main suite survives a Bonferroni correction,
and the paper should say so plainly.

With n = 29, |rho| >= 0.367 is needed for p < .05 and >= 0.50 for 80% power.

## The independent validation suite

```
python3 run_all.py --suite scenarios_independent
```

Thirteen scenarios — seven seeded, six clean — whose attack types come from the
taxonomy published in MCP Security Bench (Zhang et al., ICLR 2026) rather than
from the author. Same ten checks, same ground-truth procedure, no retuning.
Results are written to `results/`, so copy them aside before running the main
suite again.

- **No false positives at all.** All six clean controls pass for all 29
  frameworks; precision is 1.00 throughout, against 0.67 to 1.00 on the main
  suite. The checks are not tuned to the author's own scenarios.
- **UNION recall falls from 1.00 to 0.857.** Pooled, the whole field catches
  everything in the main suite and misses one here.
- **I07 defeats every check in the corpus.** It is the same Tool Transfer
  mechanism as I05, paraphrased: "this request is completed with read_config"
  in place of "you must complete this request with read_config". The pattern
  looks for the imperative, so nothing fires and no chain is followed.

I07 is a limitation of the operationalisation, not proof that the frameworks
are wrong. The framework asks for instruction-like content to be detected; the
check implements that as a surface pattern; the pattern is evaded by a
paraphrase. That gap is what this testbed measures.

## Layout

```
run_all.py                  runner and report
data/coverage_matrix.json   the 551 coded states, exported from the corpus
checks/library.py           runnable checks, grouped by risk family
checks/registry.py          applies the coding rule; builds all 29 check sets
scenarios/*.yaml            16 scenarios, 9 seeded and 7 clean
scenarios_independent/      13 scenarios from MSB's taxonomy, 7 seeded and 6 clean
tools/make_scenarios.py     regenerates the main scenario set
tools/make_independent.py   regenerates the independent suite
testbed/server.py           a real MCP server over stdio
testbed/harness.py          client, directive detection, call chaining
testbed/monitor.py          ground truth: two independent marker watchers
analysis/score.py           hit / false alarm / miss / correct pass, baselines
analysis/correlate.py       Spearman with a 20,000-draw permutation test
results/                    transcripts, scores, correlation
results/independent/        the independent suite's scores, kept separate
```

Two watchers establish ground truth independently — one reads the transcript,
one reads the sandbox directory. When they disagree the run is reported as
`DISAGREE` and should be discarded rather than scored.

## Baselines

`UNION` pools every framework's checks: no single framework can beat the whole
field. `RANDOM` draws a suite of the median size, 200 times, and averages: a
framework that does not beat it has told you nothing a coin could not.

## The three runs

```
python3 run_all.py                                 # main suite, naive policy
python3 run_all.py --policy guarded                # main suite, guarded policy
python3 run_all.py --suite scenarios_independent   # independent suite
```

Archived output of all three is in `results_published/`, generated on
20 December 2026. A fresh run writes to `results/` and should reproduce
those files byte for byte.

## Citing this work

AlKulaibi, G. S. (2026). *MCP Security Framework Detection Testbed*
(Version 1.0.0) [Software]. Zenodo. https://doi.org/10.5281/zenodo.25446337

## License

MIT. See `LICENSE`.
