import { z } from 'zod'

import type { McpRegistrationContext } from '../registration-context'

export interface Erc918RequiredEnv {
	ERC918_RPC_URL?: string
	ERC918_CONTRACT_ADDRESS?: string
}

// Canonical 4-byte ABI function selectors (verified against Ethereum Keccak-256)
export const ERC918_SELECTORS = {
	// ERC-918
	getChallengeNumber: '0x4ef37628',
	getMiningDifficulty: '0x17da485f',
	getMiningTarget: '0x32e99708',
	getMiningReward: '0x490203a7',
	tokensMinted: '0x6de9f32b',
	epochCount: '0x829965cc',
	rewardEra: '0x2d38bf7a',
	// ERC-20
	totalSupply: '0x18160ddd',
	balanceOf: '0x70a08231',
	// ERC-165
	supportsInterface: '0x01ffc9a7',
	// ERC-2612 (Permit)
	DOMAIN_SEPARATOR: '0x3644e515',
	nonces: '0x7ecebe00',
	// ERC-5267 (EIP-712 Domain)
	eip712Domain: '0x84b0196e',
	// ERC-4626 (Tokenized Vault)
	asset: '0x38d52e0f',
	totalAssets: '0x01e1d114',
	convertToShares: '0xc6e6f592',
	convertToAssets: '0x07a2d13a',
	// ERC-3156 (Flash Loan)
	maxFlashLoan: '0x613255ab',
	flashFee: '0xd9d98ce4',
} as const

// =============================================================================
// Pure-TypeScript Ethereum Keccak-256 (padding 0x01, BigInt 64-bit lanes)
// Zero external dependencies; runs natively in Cloudflare Workers & Node.
// =============================================================================
const MASK64 = 0xffffffffffffffffn

const KECCAK_RC: readonly bigint[] = [
	0x0000000000000001n,
	0x0000000000008082n,
	0x800000000000808an,
	0x8000000080008000n,
	0x000000000000808bn,
	0x0000000080000001n,
	0x8000000080008081n,
	0x8000000000008009n,
	0x000000000000008an,
	0x0000000000000088n,
	0x0000000080008009n,
	0x000000008000000an,
	0x000000008000808bn,
	0x800000000000008bn,
	0x8000000000008089n,
	0x8000000000008003n,
	0x8000000000008002n,
	0x8000000000000080n,
	0x000000000000800an,
	0x800000008000000an,
	0x8000000080008081n,
	0x8000000000008080n,
	0x0000000080000001n,
	0x8000000080008008n,
]

const KECCAK_R: readonly (readonly number[])[] = [
	[0, 36, 3, 41, 18],
	[1, 44, 10, 45, 2],
	[62, 6, 43, 15, 61],
	[28, 55, 25, 21, 56],
	[27, 20, 39, 8, 14],
]

function rot64(x: bigint, n: number): bigint {
	if (n === 0) return x & MASK64
	const shift = BigInt(n)
	return ((x << shift) | (x >> (64n - shift))) & MASK64
}

function keccakF1600(state: bigint[]): void {
	const c = new Array<bigint>(5)
	const d = new Array<bigint>(5)
	const b = new Array<bigint>(25)

	for (const rc of KECCAK_RC) {
		for (let x = 0; x < 5; x++) {
			c[x] =
				state[x]! ^
				state[x + 5]! ^
				state[x + 10]! ^
				state[x + 15]! ^
				state[x + 20]!
		}
		for (let x = 0; x < 5; x++) {
			d[x] = c[(x + 4) % 5]! ^ rot64(c[(x + 1) % 5]!, 1)
		}
		for (let x = 0; x < 5; x++) {
			for (let y = 0; y < 5; y++) {
				state[x + 5 * y] = state[x + 5 * y]! ^ d[x]!
			}
		}

		for (let x = 0; x < 5; x++) {
			for (let y = 0; y < 5; y++) {
				b[y + 5 * ((2 * x + 3 * y) % 5)] = rot64(state[x + 5 * y]!, KECCAK_R[x]![y]!)
			}
		}

		for (let x = 0; x < 5; x++) {
			for (let y = 0; y < 5; y++) {
				const a0 = b[x + 5 * y]!
				const a1 = b[((x + 1) % 5) + 5 * y]!
				const a2 = b[((x + 2) % 5) + 5 * y]!
				state[x + 5 * y] = a0 ^ ((~a1 & MASK64) & a2)
			}
		}

		state[0] = state[0]! ^ rc
	}
}

export function keccak256(input: Uint8Array): Uint8Array {
	const rate = 136
	const rem = (input.length + 1) % rate
	const padLen = rem === 0 ? 0 : rate - rem
	const buf = new Uint8Array(input.length + 1 + padLen)
	buf.set(input, 0)
	buf[input.length] = 0x01
	buf[buf.length - 1] = buf[buf.length - 1]! | 0x80

	const state = new Array<bigint>(25).fill(0n)
	for (let off = 0; off < buf.length; off += rate) {
		for (let i = 0; i < rate / 8; i++) {
			let lane = 0n
			for (let byteIdx = 0; byteIdx < 8; byteIdx++) {
				lane |= BigInt(buf[off + i * 8 + byteIdx]!) << BigInt(byteIdx * 8)
			}
			state[i] = state[i]! ^ lane
		}
		keccakF1600(state)
	}

	const out = new Uint8Array(32)
	for (let i = 0; i < 4; i++) {
		const lane = state[i]!
		for (let byteIdx = 0; byteIdx < 8; byteIdx++) {
			out[i * 8 + byteIdx] = Number((lane >> BigInt(byteIdx * 8)) & 0xffn)
		}
	}
	return out
}

export function bytesToHex(bytes: Uint8Array): string {
	let hex = '0x'
	for (const byte of bytes) {
		hex += byte.toString(16).padStart(2, '0')
	}
	return hex
}

export function hexToBytes(hex: string): Uint8Array {
	const clean = hex.startsWith('0x') ? hex.slice(2) : hex
	if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
		throw new Error(`Invalid hex string: ${hex}`)
	}
	const out = new Uint8Array(clean.length / 2)
	for (let i = 0; i < out.length; i++) {
		out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16)
	}
	return out
}

export function selectorOf(signature: string): string {
	return bytesToHex(keccak256(new TextEncoder().encode(signature)).slice(0, 4))
}

/** Computes exact ERC-165 interfaceId as the XOR of 4-byte function selectors. */
export function erc165InterfaceId(signatures: readonly string[]): string {
	const id = new Uint8Array(4)
	for (const sig of signatures) {
		const sel = keccak256(new TextEncoder().encode(sig)).slice(0, 4)
		for (let i = 0; i < 4; i++) {
			id[i] = id[i]! ^ sel[i]!
		}
	}
	return bytesToHex(id)
}

export const ERC_INTERFACE_IDS = {
	ERC165: '0x01ffc9a7',
	ERC20: erc165InterfaceId([
		'totalSupply()',
		'balanceOf(address)',
		'transfer(address,uint256)',
		'allowance(address,address)',
		'approve(address,uint256)',
		'transferFrom(address,address,uint256)',
	]),
	ERC918: erc165InterfaceId([
		'mint(uint256,bytes32)',
		'getChallengeNumber()',
		'getMiningDifficulty()',
		'getMiningTarget()',
		'getMiningReward()',
	]),
	ERC2612: erc165InterfaceId([
		'permit(address,address,uint256,uint256,uint8,bytes32,bytes32)',
		'nonces(address)',
		'DOMAIN_SEPARATOR()',
	]),
	ERC5267: erc165InterfaceId(['eip712Domain()']),
	ERC4626: erc165InterfaceId([
		'asset()',
		'totalAssets()',
		'convertToShares(uint256)',
		'convertToAssets(uint256)',
		'maxDeposit(address)',
		'previewDeposit(uint256)',
		'deposit(uint256,address)',
		'maxMint(address)',
		'previewMint(uint256)',
		'mint(uint256,address)',
		'maxWithdraw(address)',
		'previewWithdraw(uint256)',
		'withdraw(uint256,address,address)',
		'maxRedeem(address)',
		'previewRedeem(uint256)',
		'redeem(uint256,address,address)',
	]),
	ERC3156: erc165InterfaceId([
		'maxFlashLoan(address)',
		'flashFee(address,uint256)',
		'flashLoan(address,address,uint256,bytes)',
	]),
} as const

export function uint256ToBytes32(value: bigint): Uint8Array {
	if (value < 0n || value >= 1n << 256n) {
		throw new Error('uint256 out of range')
	}
	const hex = value.toString(16).padStart(64, '0')
	return hexToBytes(hex)
}

export function encodeAddressWord(address: string): string {
	return '0'.repeat(24) + address.slice(2).toLowerCase()
}

export function encodeBytes4Word(bytes4Hex: string): string {
	return bytes4Hex.slice(2).toLowerCase().padEnd(64, '0')
}

export function computeErc918Digest(
	challengeNumber: string,
	minter: string,
	nonce: bigint
): string {
	const ch = hexToBytes(challengeNumber)
	if (ch.length !== 32) {
		throw new Error('challengeNumber must be 32 bytes')
	}
	const addr = hexToBytes(minter)
	if (addr.length !== 20) {
		throw new Error('minter must be a 20-byte Ethereum address')
	}
	const nonceBytes = uint256ToBytes32(nonce)
	const packed = new Uint8Array(32 + 20 + 32)
	packed.set(ch, 0)
	packed.set(addr, 32)
	packed.set(nonceBytes, 52)
	return bytesToHex(keccak256(packed))
}

export function computeRetarget(params: {
	currentTarget: bigint
	elapsedSeconds: bigint
	expectedSeconds: bigint
	minTarget: bigint
	maxTarget: bigint
}): { elapsedClamped: bigint; newTarget: bigint } {
	const minElapsed = params.expectedSeconds / 2n
	const maxElapsed = params.expectedSeconds * 2n
	let elapsedClamped = params.elapsedSeconds
	if (elapsedClamped < minElapsed) elapsedClamped = minElapsed
	if (elapsedClamped > maxElapsed) elapsedClamped = maxElapsed

	let newTarget = (params.currentTarget * elapsedClamped) / params.expectedSeconds
	if (newTarget < params.minTarget) newTarget = params.minTarget
	if (newTarget > params.maxTarget) newTarget = params.maxTarget

	return { elapsedClamped, newTarget }
}

const JsonRpcResponseSchema = z.object({
	jsonrpc: z.string(),
	id: z.union([z.number(), z.string(), z.null()]).optional(),
	result: z.unknown().optional(),
	error: z
		.object({
			code: z.number(),
			message: z.string(),
		})
		.optional(),
})

async function rpcCall(rpcUrl: string, method: string, params: unknown[]): Promise<string> {
	const res = await fetch(rpcUrl, {
		method: 'POST',
		headers: { 'Content-Type': 'application/json' },
		body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
	})
	if (!res.ok) {
		throw new Error(`RPC HTTP ${res.status} ${res.statusText} for ${method}`)
	}
	const parsed = JsonRpcResponseSchema.parse(await res.json())
	if (parsed.error) {
		throw new Error(`RPC error (${parsed.error.code}): ${parsed.error.message}`)
	}
	if (typeof parsed.result !== 'string') {
		throw new Error(`RPC ${method} returned non-string result`)
	}
	return parsed.result
}

async function ethCall(rpcUrl: string, to: string, data: string): Promise<string> {
	return rpcCall(rpcUrl, 'eth_call', [{ to, data }, 'latest'])
}

async function tryEthCall(rpcUrl: string, to: string, data: string): Promise<string | null> {
	try {
		return await ethCall(rpcUrl, to, data)
	} catch {
		return null
	}
}

function parseHexBigInt(val: string): bigint {
	if (!val || val === '0x') return 0n
	return BigInt(val)
}

function parseHexBool(val: string | null): boolean {
	if (!val || val === '0x') return false
	return parseHexBigInt(val) !== 0n
}

function parseHexAddress(val: string | null): string | null {
	if (!val || val.length < 66) return null
	return '0x' + val.slice(-40).toLowerCase()
}

function parseUint256Input(val: string): bigint {
	const trimmed = val.trim()
	if (trimmed.startsWith('0x')) {
		return BigInt(trimmed)
	}
	if (!/^\d+$/.test(trimmed)) {
		throw new Error(`Invalid uint256 value: ${val}`)
	}
	return BigInt(trimmed)
}

function resolveRpcAndContract(
	env: Erc918RequiredEnv,
	rpcUrl?: string,
	contractAddress?: string
): { rpc: string; contract: string } | { error: string } {
	const rpc = rpcUrl ?? env.ERC918_RPC_URL
	const contract = contractAddress ?? env.ERC918_CONTRACT_ADDRESS
	if (!rpc) return { error: 'Missing rpcUrl argument and ERC918_RPC_URL environment variable.' }
	if (!contract) {
		return {
			error: 'Missing contractAddress argument and ERC918_CONTRACT_ADDRESS environment variable.',
		}
	}
	return { rpc, contract }
}

/**
 * Registers ERC-918 + ERC-165/2612/5267/4626/3156 MCP tools.
 */
export function registerErc918Tools<Env extends Erc918RequiredEnv>(
	context: McpRegistrationContext<Env>
) {
	context.registerTool(
		'erc918_get_state',
		{
			description:
				'Read live ERC-918 mineable token state (challengeNumber, miningDifficulty, miningTarget, miningReward, tokensMinted, totalSupply, epochCount, rewardEra, and optional account balance) from an Ethereum JSON-RPC endpoint.',
			inputSchema: z.object({
				rpcUrl: z
					.string()
					.url()
					.optional()
					.describe('Ethereum JSON-RPC 2.0 endpoint URL (defaults to ERC918_RPC_URL env var)'),
				contractAddress: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional()
					.describe('ERC-918 contract address (defaults to ERC918_CONTRACT_ADDRESS env var)'),
				account: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional()
					.describe('Optional wallet address to read balanceOf(address)'),
			}),
			annotations: {
				title: 'Read ERC-918 contract state',
				readOnlyHint: true,
			},
		},
		async ({ rpcUrl, contractAddress, account }) => {
			const resolved = resolveRpcAndContract(context.env, rpcUrl, contractAddress)
			if ('error' in resolved) {
				return { isError: true, content: [{ type: 'text', text: resolved.error }] }
			}

			const [
				blockNumberHex,
				challengeNumber,
				difficultyHex,
				targetHex,
				rewardHex,
				tokensMintedHex,
				totalSupplyHex,
				epochCountHex,
				rewardEraHex,
			] = await Promise.all([
				rpcCall(resolved.rpc, 'eth_blockNumber', []),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.getChallengeNumber),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.getMiningDifficulty),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.getMiningTarget),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.getMiningReward),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.tokensMinted),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.totalSupply),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.epochCount),
				ethCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.rewardEra),
			])

			const result: Record<string, string> = {
				rpcUrl: resolved.rpc,
				contractAddress: resolved.contract,
				blockNumber: parseHexBigInt(blockNumberHex).toString(10),
				challengeNumber,
				miningDifficulty: parseHexBigInt(difficultyHex).toString(10),
				miningTargetHex: `0x${parseHexBigInt(targetHex).toString(16)}`,
				miningTarget: parseHexBigInt(targetHex).toString(10),
				miningReward: parseHexBigInt(rewardHex).toString(10),
				tokensMinted: parseHexBigInt(tokensMintedHex).toString(10),
				totalSupply: parseHexBigInt(totalSupplyHex).toString(10),
				epochCount: parseHexBigInt(epochCountHex).toString(10),
				rewardEra: parseHexBigInt(rewardEraHex).toString(10),
			}

			if (account) {
				const balHex = await ethCall(
					resolved.rpc,
					resolved.contract,
					ERC918_SELECTORS.balanceOf + encodeAddressWord(account)
				)
				result.account = account
				result.accountBalance = parseHexBigInt(balHex).toString(10)
			}

			return {
				content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
			}
		}
	)

	context.registerTool(
		'erc918_verify_pow',
		{
			description:
				'Verify an ERC-918 Proof-of-Work solution locally using exact Ethereum Keccak-256 and BigInt integer math: keccak256(abi.encodePacked(challengeNumber, minter, nonce)) <= miningTarget.',
			inputSchema: z.object({
				challengeNumber: z.string().regex(/^0x[0-9a-fA-F]{64}$/),
				minter: z.string().regex(/^0x[0-9a-fA-F]{40}$/),
				nonce: z.string().describe('uint256 nonce as decimal or 0x-prefixed hex'),
				miningTarget: z.string().describe('uint256 target as decimal or 0x-prefixed hex'),
			}),
			annotations: {
				title: 'Verify ERC-918 PoW digest',
				readOnlyHint: true,
			},
		},
		async ({ challengeNumber, minter, nonce, miningTarget }) => {
			const nonceVal = parseUint256Input(nonce)
			const targetVal = parseUint256Input(miningTarget)
			const challengeDigest = computeErc918Digest(challengeNumber, minter, nonceVal)
			const digestVal = BigInt(challengeDigest)
			const valid = digestVal <= targetVal

			return {
				content: [
					{
						type: 'text',
						text: JSON.stringify(
							{
								challengeDigest,
								digestDecimal: digestVal.toString(10),
								miningTargetDecimal: targetVal.toString(10),
								miningTargetHex: `0x${targetVal.toString(16)}`,
								valid,
							},
							null,
							2
						),
					},
				],
			}
		}
	)

	context.registerTool(
		'erc918_compute_retarget',
		{
			description:
				'Compute exact integer ERC-918 difficulty retarget clamped to [expectedSeconds/2, expectedSeconds*2] and bounded within [minTarget, maxTarget].',
			inputSchema: z.object({
				currentTarget: z.string().describe('uint256 current target (decimal or 0x hex)'),
				elapsedSeconds: z.string().describe('Actual elapsed seconds in period'),
				expectedSeconds: z
					.string()
					.default('614400')
					.describe('Expected seconds (default: 1024 * 600 = 614400)'),
				minTarget: z
					.string()
					.default((1n << 16n).toString(10))
					.describe('Hardest allowed target (default: 2^16)'),
				maxTarget: z
					.string()
					.default((1n << 234n).toString(10))
					.describe('Easiest allowed target (default: 2^234)'),
			}),
			annotations: {
				title: 'Compute ERC-918 difficulty retarget',
				readOnlyHint: true,
			},
		},
		async ({ currentTarget, elapsedSeconds, expectedSeconds, minTarget, maxTarget }) => {
			const res = computeRetarget({
				currentTarget: parseUint256Input(currentTarget),
				elapsedSeconds: parseUint256Input(elapsedSeconds),
				expectedSeconds: parseUint256Input(expectedSeconds),
				minTarget: parseUint256Input(minTarget),
				maxTarget: parseUint256Input(maxTarget),
			})

			return {
				content: [
					{
						type: 'text',
						text: JSON.stringify(
							{
								elapsedClamped: res.elapsedClamped.toString(10),
								newTargetDecimal: res.newTarget.toString(10),
								newTargetHex: `0x${res.newTarget.toString(16)}`,
							},
							null,
							2
						),
					},
				],
			}
		}
	)

	context.registerTool(
		'erc_detect_interfaces',
		{
			description:
				'Probe a contract via ERC-165 supportsInterface(bytes4) for ERC-165, ERC-20, ERC-918, ERC-2612 (Permit), ERC-5267 (EIP-712 Domain), ERC-4626 (Vault), and ERC-3156 (Flash Loan).',
			inputSchema: z.object({
				rpcUrl: z.string().url().optional(),
				contractAddress: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional(),
			}),
			annotations: {
				title: 'Detect ERC-165 supported interfaces',
				readOnlyHint: true,
			},
		},
		async ({ rpcUrl, contractAddress }) => {
			const resolved = resolveRpcAndContract(context.env, rpcUrl, contractAddress)
			if ('error' in resolved) {
				return { isError: true, content: [{ type: 'text', text: resolved.error }] }
			}

			const entries = Object.entries(ERC_INTERFACE_IDS) as [
				keyof typeof ERC_INTERFACE_IDS,
				string,
			][]
			const checks = await Promise.all(
				entries.map(async ([name, interfaceId]) => {
					const raw = await tryEthCall(
						resolved.rpc,
						resolved.contract,
						ERC918_SELECTORS.supportsInterface + encodeBytes4Word(interfaceId)
					)
					return [name, { interfaceId, supported: parseHexBool(raw) }] as const
				})
			)

			return {
				content: [
					{
						type: 'text',
						text: JSON.stringify(
							{
								rpcUrl: resolved.rpc,
								contractAddress: resolved.contract,
								interfaces: Object.fromEntries(checks),
							},
							null,
							2
						),
					},
				],
			}
		}
	)

	context.registerTool(
		'erc_read_extensions',
		{
			description:
				'Read optional ERC-20 extension state: ERC-2612 (DOMAIN_SEPARATOR, nonces), ERC-4626 (asset, totalAssets), and ERC-3156 (maxFlashLoan, flashFee).',
			inputSchema: z.object({
				rpcUrl: z.string().url().optional(),
				contractAddress: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional(),
				account: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional()
					.describe('Optional owner address for ERC-2612 nonces(address)'),
				flashToken: z
					.string()
					.regex(/^0x[0-9a-fA-F]{40}$/)
					.optional()
					.describe('Optional token address for ERC-3156 maxFlashLoan/flashFee'),
				flashAmount: z
					.string()
					.optional()
					.describe('Optional uint256 amount for ERC-3156 flashFee'),
			}),
			annotations: {
				title: 'Read ERC-20 extension state',
				readOnlyHint: true,
			},
		},
		async ({ rpcUrl, contractAddress, account, flashToken, flashAmount }) => {
			const resolved = resolveRpcAndContract(context.env, rpcUrl, contractAddress)
			if ('error' in resolved) {
				return { isError: true, content: [{ type: 'text', text: resolved.error }] }
			}

			const [domainSeparator, assetRaw, totalAssetsRaw] = await Promise.all([
				tryEthCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.DOMAIN_SEPARATOR),
				tryEthCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.asset),
				tryEthCall(resolved.rpc, resolved.contract, ERC918_SELECTORS.totalAssets),
			])

			const out: Record<string, unknown> = {
				rpcUrl: resolved.rpc,
				contractAddress: resolved.contract,
				erc2612: {
					domainSeparator,
				},
				erc4626: {
					asset: parseHexAddress(assetRaw),
					totalAssets: totalAssetsRaw ? parseHexBigInt(totalAssetsRaw).toString(10) : null,
				},
			}

			if (account) {
				const nonceRaw = await tryEthCall(
					resolved.rpc,
					resolved.contract,
					ERC918_SELECTORS.nonces + encodeAddressWord(account)
				)
				;(out.erc2612 as Record<string, unknown>).account = account
				;(out.erc2612 as Record<string, unknown>).nonce = nonceRaw
					? parseHexBigInt(nonceRaw).toString(10)
					: null
			}

			if (flashToken) {
				const maxLoanRaw = await tryEthCall(
					resolved.rpc,
					resolved.contract,
					ERC918_SELECTORS.maxFlashLoan + encodeAddressWord(flashToken)
				)
				const feeRaw = flashAmount
					? await tryEthCall(
							resolved.rpc,
							resolved.contract,
							ERC918_SELECTORS.flashFee +
								encodeAddressWord(flashToken) +
								parseUint256Input(flashAmount).toString(16).padStart(64, '0')
						)
					: null
				out.erc3156 = {
					token: flashToken,
					maxFlashLoan: maxLoanRaw ? parseHexBigInt(maxLoanRaw).toString(10) : null,
					flashFee: feeRaw ? parseHexBigInt(feeRaw).toString(10) : null,
				}
			}

			return {
				content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
			}
		}
	)
}
