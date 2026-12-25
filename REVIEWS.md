# Reviews, implementations and citations

Plenipo decides whether an AI agent may act with someone's money or data. Its own tests, formal models and
internal reviews show that the code does what its authors meant; they cannot show that what the authors meant is
right, or that the specification can be implemented by someone who has not read the code. Only outside scrutiny can.

This file lists every outside review, implementation report and citation we know of, as written and including
critical ones. An entry is added when the author agrees to be listed; the text links to the original and is not
summarised in our favour. Disagreements stay listed after they are resolved, with how they were resolved.

To add one, open an [implementation report](https://github.com/plenipo-net/plenipo/issues/new?template=implementation_report.yml)
or an [independent review](https://github.com/plenipo-net/plenipo/issues/new?template=independent_review.yml),
or send a pull request to this file with a link to your text.

## Independent reviews

None yet. Internal reviews (an internal red team of the payment step on 2026-12-05, reviews by independent AI
agents at each release, CodeQL) are not listed here: they are not independent of the project. The external
security audit is tracked in [#91](https://github.com/plenipo-net/plenipo/issues/91).

## Implementations

Every verifier that passes the [conformance runner](conformance/README.md) today is written by the Plenipo
maintainers. A verifier written from the specification alone is wanted:
[#41](https://github.com/plenipo-net/plenipo/issues/41).

| Implementation | Role | Language | Written from | Vector files passed | Report |
| --- | --- | --- | --- | --- | --- |
| `plenipo` (this repository) | verifier | TypeScript | the source | all | `conformance/` |

## Citations

None listed yet. If you wrote about Plenipo, for or against, a link is welcome.
