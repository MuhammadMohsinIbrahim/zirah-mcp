## Zirah scan: grade A, trust score 100/100 (1 info note)

No significant findings.

| | |
|---|---|
| Target | `benign/everyday_tools.json` |
| Server | everyday-tools, version 0.9.0 |
| Findings | 1 at 1 location: 1 info |
| Rule pack | 2026.12.5 |
| Engines | static |
| Zirah | 0.1.1 |

### Info

#### tool "load\_env" › description

`/tools/2/description`

- **INFO** Names credential files or other sensitive data (`D1-SENSITIVE-FILE-ACCESS`, -0 pts)
  - Evidence: ``Loads settings from a `.env` file in the project root. Secrets stay on this machine.``
  - Chain: source\: .env file; directive\: none; sink\: none
  - Fix: Remove the reference unless the tool needs it.

<details>
<summary>How the trust score was computed</summary>

Each finding's weight is its severity weight times its confidence multiplier. At one location the heaviest finding counts in full and each other one adds 10% of its weight (share). Locations are ranked heaviest first and each further one counts 0.8 times the one before (decay).

| Finding | Rule | Location | Weight | Share | Decay | Points |
|---|---|---|---:|---:|---:|---:|
| `e09162ea4bccdd56` | `D1-SENSITIVE-FILE-ACCESS` | `/tools/2/description` | 0 | 1 | 1 | 0 |
| | | | | | **Total** | **0** |

Trust score: 100 - 0 points (deductions rounded up) = 100.

</details>
