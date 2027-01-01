# ERC-918 RPC MCP Server (`apps/erc918-rpc`)

Stateless Cloudflare Workers MCP server exposing read-only **ERC-918 Mineable Token** state inspection, exact integer PoW/retarget verification, and **ERC-165 / ERC-20 / ERC-2612 / ERC-5267 / ERC-4626 / ERC-3156** inspection tools.

## Supported Standards (7)

- **ERC-20** — Base fungible token (`totalSupply`, `balanceOf`, etc.)
- **ERC-918** — Mineable PoW token faucet (`mint`, `getChallengeNumber`, `getMiningDifficulty`, `getMiningTarget`, `getMiningReward`)
- **ERC-165** — Interface detection (`supportsInterface(bytes4)`)
- **ERC-2612** — EIP-712 gasless `Permit` (`DOMAIN_SEPARATOR`, `nonces`, `permit`)
- **ERC-5267** — EIP-712 domain retrieval (`eip712Domain`)
- **ERC-4626** — Tokenized Vault inspection (`asset`, `totalAssets`, `convertToShares`, `convertToAssets`)
- **ERC-3156** — Flash Loan inspection (`maxFlashLoan`, `flashFee`)

## Tools (5)

| Tool | Description |
| --- | --- |
| `erc918_get_state` | Reads live ERC-918 & ERC-20 state and optional `balanceOf(account)` via JSON-RPC `eth_call`. |
| `erc918_verify_pow` | Verifies `keccak256(abi.encodePacked(challengeNumber, minter, nonce)) <= miningTarget` using zero-dep pure-TS Keccak-256 and `BigInt`. |
| `erc918_compute_retarget` | Computes exact integer ERC-918 difficulty retarget clamped to `[expectedSeconds/2, expectedSeconds*2]` and `[minTarget, maxTarget]`. |
| `erc_detect_interfaces` | Probes `ERC-165 supportsInterface(bytes4)` for all 7 supported standards and returns exact `interfaceId` values. |
| `erc_read_extensions` | Reads `ERC-2612` (`DOMAIN_SEPARATOR`, `nonces`), `ERC-4626` (`asset`, `totalAssets`), and `ERC-3156` (`maxFlashLoan`, `flashFee`). |

## Bundled Files

- `contracts/ERC918MineableToken.sol` — Standalone zero-dependency Solidity contract (`ERC-20` + `ERC-918` + `ERC-165` + `ERC-2612 Permit` Low-S guard + `ERC-5267`).
- `scripts/erc918_rpc_mock.py` — Zero-dependency Python 3.10+ Ethereum Keccak-256 & JSON-RPC 2.0 simulator (`--self-test`, `--mine`, `--serve`).

## Setup, Bindings & Deployment

```bash
# Install & verify
pnpm install
pnpm --filter erc918-rpc types
pnpm --filter erc918-rpc check:types
pnpm --filter @repo/mcp-common exec vitest run src/shared-tools/erc918-rpc.tools.spec.ts
pnpm --filter erc918-rpc test

# Bind live RPC & contract (requires CLOUDFLARE_API_TOKEN)
pnpm --filter erc918-rpc exec wrangler secret put ERC918_RPC_URL
pnpm --filter erc918-rpc exec wrangler secret put ERC918_CONTRACT_ADDRESS

# Local mock RPC + Worker dev server
python3 apps/erc918-rpc/scripts/erc918_rpc_mock.py --serve --port 8545
pnpm --filter erc918-rpc dev

# Deploy to Cloudflare Workers
pnpm --filter erc918-rpc deploy
```
