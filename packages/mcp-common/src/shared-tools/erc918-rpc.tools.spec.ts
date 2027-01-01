import { describe, expect, it } from 'vitest'

import {
	bytesToHex,
	computeErc918Digest,
	computeRetarget,
	ERC918_SELECTORS,
	keccak256,
} from './erc918-rpc.tools'

describe('erc918-rpc.tools', () => {
	it('computes canonical Ethereum Keccak-256 (padding 0x01)', () => {
		expect(bytesToHex(keccak256(new Uint8Array()))).toBe(
			'0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
		)
	})

	it('matches canonical ERC-918 and ERC-20 4-byte selectors', () => {
		const enc = new TextEncoder()
		expect(bytesToHex(keccak256(enc.encode('getChallengeNumber()')).slice(0, 4))).toBe(
			ERC918_SELECTORS.getChallengeNumber
		)
		expect(bytesToHex(keccak256(enc.encode('getMiningDifficulty()')).slice(0, 4))).toBe(
			ERC918_SELECTORS.getMiningDifficulty
		)
		expect(bytesToHex(keccak256(enc.encode('getMiningTarget()')).slice(0, 4))).toBe(
			ERC918_SELECTORS.getMiningTarget
		)
		expect(bytesToHex(keccak256(enc.encode('getMiningReward()')).slice(0, 4))).toBe(
			ERC918_SELECTORS.getMiningReward
		)
		expect(bytesToHex(keccak256(enc.encode('totalSupply()')).slice(0, 4))).toBe('0x18160ddd')
		expect(bytesToHex(keccak256(enc.encode('balanceOf(address)')).slice(0, 4))).toBe('0x70a08231')
	})

	it('binds minter address in PoW digest (anti-MiTM)', () => {
		const challenge = bytesToHex(keccak256(new TextEncoder().encode('ERC918_GENESIS_CHALLENGE')))
		const minerA = '0x1111111111111111111111111111111111111111'
		const minerB = '0x2222222222222222222222222222222222222222'
		const dA = computeErc918Digest(challenge, minerA, 42n)
		const dB = computeErc918Digest(challenge, minerB, 42n)
		expect(dA).not.toBe(dB)
	})

	it('clamps retarget math strictly to [expected/2, expected*2]', () => {
		const current = 1n << 200n
		const expected = 614400n
		const minTarget = 1n << 16n
		const maxTarget = 1n << 234n

		const fast = computeRetarget({
			currentTarget: current,
			elapsedSeconds: 10n,
			expectedSeconds: expected,
			minTarget,
			maxTarget,
		})
		expect(fast.elapsedClamped).toBe(expected / 2n)
		expect(fast.newTarget).toBe(current / 2n)

		const slow = computeRetarget({
			currentTarget: current,
			elapsedSeconds: 10_000_000n,
			expectedSeconds: expected,
			minTarget,
			maxTarget,
		})
		expect(slow.elapsedClamped).toBe(expected * 2n)
		expect(slow.newTarget).toBe(current * 2n)
	})
})
