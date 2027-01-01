# ERC-918 RPC MCP Server (`apps/erc918-rpc`)

Stateless Cloudflare Workers MCP server exposing read-only **ERC-918 Mineable Token** state inspection and exact integer PoW/retarget verification tools.

## Tools

| Tool | Description |
| --- | --- |
| `erc918_get_state` | Reads `blockNumber`, `challengeNumber`, `miningDifficulty`, `miningTarget`, `miningReward`, `tokensMinted`, `totalSupply`, `epochCount`, `rewardEra`, and optional `balanceOf(account)` via Ethereum JSON-RPC 2.0 (`eth_call`). |
| `erc918_verify_pow` | Verifies `keccak256(abi.encodePacked(challengeNumber, minter, nonce)) <= miningTarget` using zero-dependency pure-TypeScript Ethereum Keccak-256 and `BigInt`. |
| `erc918_compute_retarget` | Computes exact integer ERC-918 difficulty retarget clamped to `[expectedSeconds/2, expectedSeconds*2]` and `[minTarget, maxTarget]`. |

## Setup & Deployment

```bash
# Install workspace dependencies (from repo root)
pnpm install

# Generate Wrangler binding types
pnpm --filter erc918-rpc types

# Typecheck & run tests
pnpm --filter erc918-rpc check:types
pnpm --filter erc918-rpc test

# Run locally (port 8978; pairs with /home/antigravity/erc918-kit/erc918_rpc_mock.py --serve --port 8545)
pnpm --filter erc918-rpc dev

# Deploy to Cloudflare Workers
pnpm --filter erc918-rpc deploy
```

## Configuration (`wrangler.jsonc`)

- `ERC918_RPC_URL`: Default Ethereum JSON-RPC 2.0 endpoint URL (overrideable per tool call).
- `ERC918_CONTRACT_ADDRESS`: Default ERC-918 token contract address (overrideable per tool call).
