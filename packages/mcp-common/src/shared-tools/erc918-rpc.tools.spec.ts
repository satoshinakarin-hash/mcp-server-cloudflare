import { describe, expect, it } from 'vitest'

import {
	bytesToHex,
	computeErc918Digest,
	computeRetarget,
	ERC_INTERFACE_IDS,
	ERC918_SELECTORS,
	erc165InterfaceId,
	keccak256,
	selectorOf,
} from './erc918-rpc.tools'

describe('erc918-rpc.tools', () => {
	it('computes canonical Ethereum Keccak-256 (padding 0x01)', () => {
		expect(bytesToHex(keccak256(new Uint8Array()))).toBe(
			'0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470'
		)
	})

	it('matches canonical ERC-918, ERC-20, ERC-165, ERC-2612, ERC-5267, ERC-4626, ERC-3156 selectors', () => {
		expect(selectorOf('getChallengeNumber()')).toBe(ERC918_SELECTORS.getChallengeNumber)
		expect(selectorOf('getMiningDifficulty()')).toBe(ERC918_SELECTORS.getMiningDifficulty)
		expect(selectorOf('getMiningTarget()')).toBe(ERC918_SELECTORS.getMiningTarget)
		expect(selectorOf('getMiningReward()')).toBe(ERC918_SELECTORS.getMiningReward)
		expect(selectorOf('totalSupply()')).toBe('0x18160ddd')
		expect(selectorOf('balanceOf(address)')).toBe('0x70a08231')
		expect(selectorOf('supportsInterface(bytes4)')).toBe('0x01ffc9a7')
		expect(selectorOf('DOMAIN_SEPARATOR()')).toBe(ERC918_SELECTORS.DOMAIN_SEPARATOR)
		expect(selectorOf('nonces(address)')).toBe(ERC918_SELECTORS.nonces)
		expect(selectorOf('eip712Domain()')).toBe(ERC918_SELECTORS.eip712Domain)
		expect(selectorOf('asset()')).toBe(ERC918_SELECTORS.asset)
		expect(selectorOf('totalAssets()')).toBe(ERC918_SELECTORS.totalAssets)
		expect(selectorOf('maxFlashLoan(address)')).toBe(ERC918_SELECTORS.maxFlashLoan)
		expect(selectorOf('flashFee(address,uint256)')).toBe(ERC918_SELECTORS.flashFee)
	})

	it('computes exact ERC-165 interfaceIds', () => {
		expect(ERC_INTERFACE_IDS.ERC165).toBe('0x01ffc9a7')
		expect(ERC_INTERFACE_IDS.ERC5267).toBe(ERC918_SELECTORS.eip712Domain)
		expect(ERC_INTERFACE_IDS.ERC20).toBe(
			erc165InterfaceId([
				'totalSupply()',
				'balanceOf(address)',
				'transfer(address,uint256)',
				'allowance(address,address)',
				'approve(address,uint256)',
				'transferFrom(address,address,uint256)',
			])
		)
		expect(ERC_INTERFACE_IDS.ERC918).toMatch(/^0x[0-9a-f]{8}$/)
		expect(ERC_INTERFACE_IDS.ERC2612).toMatch(/^0x[0-9a-f]{8}$/)
		expect(ERC_INTERFACE_IDS.ERC4626).toMatch(/^0x[0-9a-f]{8}$/)
		expect(ERC_INTERFACE_IDS.ERC3156).toMatch(/^0x[0-9a-f]{8}$/)
	})

	it('binds minter address in PoW digest (anti-MiTM)', () => {
		const challenge = bytesToHex(keccak256(new TextEncoder().encode('ERC918_GENESIS_CHALLENGE')))
		const minerA = '0x1111111111111111111111111111111111111111'
		const minerB = '0x2222222222222222222222222222222222222222'
		expect(computeErc918Digest(challenge, minerA, 42n)).not.toBe(
			computeErc918Digest(challenge, minerB, 42n)
		)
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
