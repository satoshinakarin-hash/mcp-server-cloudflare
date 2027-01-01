# ERC-918 RPC & GitHub Auth MCP Server (`apps/erc918-rpc`)

Stateless Cloudflare Workers MCP server exposing:

1. **ERC-918 Mineable Token** live state inspection & exact integer PoW/retarget verification
2. **7 ERC Standards** (`ERC-20`, `ERC-918`, `ERC-165`, `ERC-2612`, `ERC-5267`, `ERC-4626`, `ERC-3156`) discovery & extension state
3. **GitHub Authentication & Token Format Verification** (`ghp_`, `github_pat_`, `gho_`, `ghu_`, `ghs_` classic & April 2026 stateless `ghs_APPID_JWT`, `ghr_`, SAML SSO headers, and REST API identity/rate-limit check)

## Tools (7)

| Tool                           | Description                                                                                                                                                                            |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `erc918_get_state`             | Reads live ERC-918 & ERC-20 state and optional `balanceOf(account)` via JSON-RPC `eth_call` (defaults to Ethereum Mainnet **0xBitcoin** `0xB6eD7644C69416d67B522e20bC294A9a9B405B31`). |
| `erc918_verify_pow`            | Verifies `keccak256(abi.encodePacked(challengeNumber, minter, nonce)) <= miningTarget` using zero-dep pure-TS Keccak-256 and `BigInt`.                                                 |
| `erc918_compute_retarget`      | Computes exact integer ERC-918 difficulty retarget clamped to `[expectedSeconds/2, expectedSeconds*2]` and `[minTarget, maxTarget]`.                                                   |
| `erc_detect_interfaces`        | Probes `ERC-165 supportsInterface(bytes4)` for all 7 supported standards and returns exact `interfaceId` values.                                                                       |
| `erc_read_extensions`          | Reads `ERC-2612` (`DOMAIN_SEPARATOR`, `nonces`), `ERC-4626` (`asset`, `totalAssets`), and `ERC-3156` (`maxFlashLoan`, `flashFee`).                                                     |
| `github_classify_token_format` | Locally classifies GitHub tokens (`github_pat_`, `ghp_`, `gho_`, `ghu_`, `ghs_` classic 40-char vs April 2026 stateless `ghs_APPID_JWT`, `ghr_`) with strict secret redaction.         |
| `github_verify_api_auth`       | Verifies live GitHub REST API authentication (`/rate_limit` & `/user`), OAuth scopes / fine-grained permission headers, SAML SSO indicators, and core quota.                           |

## Bundled Files & CI/CD

- `contracts/ERC918MineableToken.sol` — Standalone zero-dependency Solidity contract (`ERC-20` + `ERC-918` + `ERC-165` + `ERC-2612 Permit` Low-S guard + `ERC-5267`).
- `scripts/erc918_rpc_mock.py` — Zero-dependency Python 3.10+ Ethereum Keccak-256 & JSON-RPC 2.0 simulator (`--self-test`, `--mine`, `--serve`).
- `.github/workflows/erc918-rpc.yml` — GitHub Actions CI/CD workflow using built-in `GITHUB_TOKEN` (`permissions: contents: read`) and Cloudflare Workers auto-deploy (`CLOUDFLARE_API_TOKEN`).

## Setup, Bindings & Deployment

```bash
# Install, format & verify
pnpm install
pnpm --filter erc918-rpc types
pnpm --filter erc918-rpc check:types
pnpm --filter erc918-rpc check:lint
pnpm --filter @repo/mcp-common exec vitest run \
  src/shared-tools/erc918-rpc.tools.spec.ts \
  src/shared-tools/github-auth.tools.spec.ts
pnpm --filter erc918-rpc test

# Bind optional Worker secrets (requires CLOUDFLARE_API_TOKEN)
pnpm --filter erc918-rpc exec wrangler secret put GITHUB_TOKEN
pnpm --filter erc918-rpc exec wrangler secret put ERC918_RPC_URL
pnpm --filter erc918-rpc exec wrangler secret put ERC918_CONTRACT_ADDRESS

# Deploy to Cloudflare Workers
pnpm --filter erc918-rpc exec wrangler deploy --env production
```
