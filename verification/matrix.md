# Published outcome matrix, derived from replay output

Reference: https://lugano.ai/research/verifier-pilot/ table 'What each verifier did with bad evidence', retrieved 2026-12-07. 4 November 2026, under each vendor's default policy.

| Verifier tested | Stale refused | Replayed refused | Altered refused | GPU tied to CPU |
| --- | --- | --- | --- | --- |
| Tinfoil Go SDK, pre-release 511d10c | Yes | Yes | Yes | No GPU check |
| Maple SDK at 22163fde | Yes | Yes | Yes | No GPU |
| NEAR AI JS SDK 0.2.1 | Yes | Yes | Partly | No, by design |
| Phala TS verifier 0.11.0 | Partly | Yes | Partly | No GPU check |
| Venice CLI 2.1.0 | Partly | Partly | Partly | No GPU check |
| Venice docs snippet | Partly | Partly | Partly | No GPU check |

## Cell provenance notes

- **Maple SDK at 22163fde — GPU tied to CPU:** Carried code-reading record assertion: the relay row this cell derives from (maple relay|verdict, observed not_applicable, code_ref sdk/src/lib/attestation.ts:14-24, document schema has no GPU field) is regenerated from the record, not replayed at runtime. Independently code-verifiable at the pinned commit.

All other cells derive from replayed verdict-level rows.
