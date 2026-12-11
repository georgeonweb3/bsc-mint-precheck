---
name: bsc-mint-precheck
description: |
  Use whenever the user sends a BNB Chain (BSC) mint/claim URL or contract
  address (CA), asks "check this mint", "is this free/open", "precheck this
  drop", or when the Agentic BNB Opportunity Hunter finds a new mint/claim
  candidate. Runs a read-only script FIRST (before any AI research) that
  identifies the contract, its mint/claim functions, price, wallet
  eligibility, remaining quota and open status, simulates the mint with
  eth_call, flags risks, and matches the contract's ABI shape against a
  local experience library of past successes and failures. The precheck
  never signs, never approves and never pays. Since 2026-11-04 the user
  pre-authorizes signing without asking when a scan is a free mint/claim
  or pays at most $0.01 (and every other gate passes); above that,
  results go to the user for confirmation before any execution step.
metadata:
  author: georgeonweb3 + Muse
  version: '1.0.0'
---

# BSC Mint Precheck Skill

Built for George Agbe's agentic BNB workflow (Binance Agentic Wallet
`<your-agent-wallet>`, Agent ID `georgeonweb3.ai`).

## The one command

```bash
python3 ./scripts/bsc_mint_precheck.py <URL-or-0xCA> [--wallet 0x...] [--out report.json]
```

- Input can be a bare contract address, text containing an address, or a
  project/mint page URL (the script extracts candidate addresses from the
  page, ranking BscScan links and addresses near "contract/mint/CA" first).
- Output: a human report on stdout and, with `--out`, a JSON report. Every
  run logs the seconds spent in each step (resolve, bytecode/proxy,
  parallel probes, simulation, risk, library match) plus a total.
- Self-test: `--selftest` verifies the built-in Keccak-256 against known
  vectors (the script needs no third-party packages — pure stdlib Python).

## What the script checks (all read-only, in parallel)

1. **Contract facts** — code exists, code size, current block; EIP-1967
   proxy detection (implementation + admin slots). For a proxy, the
   fingerprint follows the implementation.
2. **Function fingerprint** — which known mint/claim/price/open/eligibility
   functions are present in the bytecode (selector scan).
3. **Identity** — name, symbol, decimals, ERC721/ERC1155 via ERC-165,
   owner, paused.
4. **Supply / quota** — totalSupply vs maxSupply / MAX_SUPPLY /
   maxTotalSupply / collectionSize → remaining quota.
5. **Price** — probes mintPrice, price, cost, getPrice, publicPrice,
   salePrice, claimFee, fee, tokenPrice and more. Any value above 0 is
   flagged NOT GAS-ONLY (the Nomio lesson: a "free claim" can hide an
   anti-Sybil fee; the CodexNFT lesson: price can read 0 while a creator
   fee rides on top — the script flags what it can see and says what it
   cannot).
6. **Open status** — probes mintOpen, publicSaleActive, saleActive,
   claimOpen, mintingEnabled and siblings, plus paused.
7. **Wallet eligibility** — balanceOf for the wallet, minted-count probes
   (mintedBy, addressMintedBalance, ...), whitelist/hasMinted probes.
8. **Simulation** — eth_call (never a transaction) of every mint/claim
   candidate found in the bytecode, from the wallet, first with value 0
   and — if a price was found — again with value = price. Revert reasons
   are captured.
9. **Risk flags** — upgradeable proxy, sold out, not open, paused, paid
   price, owner centralisation note, heuristic DELEGATECALL note. It
   states plainly what it does NOT cover: BscScan source verification and
   the honeypot/tax token audit still run before any execution
   (hunter rule 2).

## Experience library (requirement: learn from every attempt)

`references/experience_library.jsonl` — one JSON object per project:
contract features, mint method, transaction parameters, outcome and the
failure reason for failures. Seeded with the 2026-11-03 hunter history
(AGENT MAO success; BLOB Miner, HIRELINGS sold out; Nomio fee +
ineligible; CodexNFT creator fee; Flaggies expired; AISNACK balance
gate; Ptah pending).

- Every precheck matches the new contract against the library: exact
  contract match first, then ABI-shape similarity (Jaccard over the
  selector fingerprint). A match ≥ 0.5 means the identification path is
  reused — the report says so — **but address, price and parameters are
  always re-verified live in the same run**. History never substitutes
  for verification.
- After any real attempt (success or failure), record it:
  `--record-outcome <outcome> --project <name> --failure-reason "..."`.
- Spend AI analysis only when the report says the shape is unfamiliar or
  the verdict is `UNKNOWN_NEEDS_AI_REVIEW`, or an anomaly is unexplained.
  Routine shapes should end at the script.

Known v1 limitation: a page with several contract addresses yields a
ranked candidate list (`all_candidates` in the JSON report); the run
prechecks the top one. If the others matter (e.g. separate mint vs claim
contracts), run the precheck again per candidate address.

## Verdicts

`OPEN_FREE_LIKELY`, `OPEN_FREE_LIKELY_BY_SIMULATION`,
`FREE_PRICE_BUT_OPEN_UNCONFIRMED`, `PAID_NOT_FREE`, `SOLD_OUT`,
`NOT_OPEN`, `NOT_A_CONTRACT`, `UNRESOLVED_INPUT`,
`UNKNOWN_NEEDS_AI_REVIEW`.

**NOT_A_CONTRACT is not trusted on one read (2026-11-19, PACTURE):** the
script's bytecode fetch can fail transiently and bail as NOT_A_CONTRACT
for a live contract. Before reporting a contract as dead, verify with
direct `eth_getCode` on 2–3 independent RPCs (bsc-dataseed.binance.org,
bsc.drpc.org, defibit). Only if all agree there is no code is the verdict
reported as fact; disagreement or RPC failure downgrades it to
`UNKNOWN_NEEDS_AI_REVIEW`. Never tell George a contract is dead off one
precheck read. (Claim+means pairing: verification-nuggets N1.)

## Workflow (standing instruction from the user, 2026-11-03; auto-sign expansion added 2026-11-04)

1. User sends a URL or CA → run this precheck FIRST → present the result
   (contract, price, eligibility, quota, open status, anomalies, verdict,
   library match, step timings). Then: if the amount paid to the contract
   is 0 or at most $0.01 USD and every other gate passes (official
   corroboration, contract check, clean preview, no approvals), proceed
   to execution WITHOUT waiting for confirmation (user authorization,
   2026-11-04). Above $0.01, or with any anomaly, **wait for the user's
   confirmation** before any execution path.
2. The Agentic BNB Opportunity Hunter runs this precheck on every new
   candidate it finds, before deeper research, and logs the verdict in
   its tracker.
3. Execution, if the user confirms, is a separate step through the
   Binance Agentic Wallet skill (`baw contract-call preview` → execute),
   with all hunter guardrails intact (free/gas-only only, preview must
   show value == 0, no approvals). This skill itself never executes.
   For any PAID or BATCH mint (the baw preview shows no gas cost), first
   run the BSC Gas Guard skill (<workspace>/custom-skills/bsc-gas-guard):
   `estimate` the exact calldata against a gas budget, and for batches
   run its `batch` economics check. An OVER_BUDGET, REVERT or
   CANNOT_BREAK_EVEN verdict stops the execution path.
4. After the attempt, record the outcome in the experience library.
