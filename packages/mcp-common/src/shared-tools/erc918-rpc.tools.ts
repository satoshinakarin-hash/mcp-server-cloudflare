import { z } from 'zod'

import type { McpRegistrationContext } from '../registration-context'

export interface Erc918RequiredEnv {
	ERC918_RPC_URL?: string
	ERC918_CONTRACT_ADDRESS?: string
}

// Canonical 4-byte ABI function selectors (verified against Ethereum Keccak-256)
export const ERC918_SELECTORS = {
	getChallengeNumber: '0x4ef37628',
	getMiningDifficulty: '0x17da485f',
	getMiningTarget: '0x32e99708',
	getMiningReward: '0x490203a7',
	tokensMinted: '0x6de9f32b',
	totalSupply: '0x18160ddd',
	epochCount: '0x829965cc',
	rewardEra: '0x2d38bf7a',
	balanceOf: '0x70a08231',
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
		// Theta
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

		// Rho & Pi
		for (let x = 0; x < 5; x++) {
			for (let y = 0; y < 5; y++) {
				b[y + 5 * ((2 * x + 3 * y) % 5)] = rot64(state[x + 5 * y]!, KECCAK_R[x]![y]!)
			}
		}

		// Chi
		for (let x = 0; x < 5; x++) {
			for (let y = 0; y < 5; y++) {
				const a0 = b[x + 5 * y]!
				const a1 = b[((x + 1) % 5) + 5 * y]!
				const a2 = b[((x + 2) % 5) + 5 * y]!
				state[x + 5 * y] = a0 ^ ((~a1 & MASK64) & a2)
			}
		}

		// Iota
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

export function uint256ToBytes32(value: bigint): Uint8Array {
	if (value < 0n || value >= 1n << 256n) {
		throw new Error('uint256 out of range')
	}
	const hex = value.toString(16).padStart(64, '0')
	return hexToBytes(hex)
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

function parseHexBigInt(val: string): bigint {
	if (!val || val === '0x') return 0n
	return BigInt(val)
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

/**
 * Registers ERC-918 RPC inspection and exact PoW verification tools.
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
			const targetRpc = rpcUrl ?? context.env.ERC918_RPC_URL
			const targetContract = contractAddress ?? context.env.ERC918_CONTRACT_ADDRESS

			if (!targetRpc) {
				return {
					isError: true,
					content: [
						{
							type: 'text',
							text: 'Missing rpcUrl argument and ERC918_RPC_URL environment variable.',
						},
					],
				}
			}
			if (!targetContract) {
				return {
					isError: true,
					content: [
						{
							type: 'text',
							text: 'Missing contractAddress argument and ERC918_CONTRACT_ADDRESS environment variable.',
						},
					],
				}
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
				rpcCall(targetRpc, 'eth_blockNumber', []),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.getChallengeNumber),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.getMiningDifficulty),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.getMiningTarget),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.getMiningReward),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.tokensMinted),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.totalSupply),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.epochCount),
				ethCall(targetRpc, targetContract, ERC918_SELECTORS.rewardEra),
			])

			const result: Record<string, string> = {
				rpcUrl: targetRpc,
				contractAddress: targetContract,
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
				const balData =
					ERC918_SELECTORS.balanceOf + '0'.repeat(24) + account.slice(2).toLowerCase()
				const balHex = await ethCall(targetRpc, targetContract, balData)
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
}
