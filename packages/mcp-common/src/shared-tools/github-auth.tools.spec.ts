import { describe, expect, it } from 'vitest'

import { classifyGithubTokenFormat } from './github-auth.tools'

describe('github-auth.tools', () => {
	it('classifies all 6 official GitHub token prefixes and never leaks raw secrets', () => {
		const samples = [
			{
				raw: 'ghp_1234567890abcdefghijklmnopqrstuvwxyz',
				expectedKind: 'pat_classic',
				prefix: 'ghp_',
			},
			{
				raw: 'github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG',
				expectedKind: 'pat_fine_grained',
				prefix: 'github_pat_',
			},
			{
				raw: 'gho_1234567890abcdefghijklmnopqrstuvwxyz',
				expectedKind: 'oauth_user',
				prefix: 'gho_',
			},
			{
				raw: 'ghu_1234567890abcdefghijklmnopqrstuvwxyz',
				expectedKind: 'github_app_user',
				prefix: 'ghu_',
			},
			{
				raw: 'ghs_1234567890abcdefghijklmnopqrstuvwxyz',
				expectedKind: 'github_app_installation_legacy',
				prefix: 'ghs_',
			},
			{
				raw: 'ghr_1234567890abcdefghijklmnopqrstuvwxyz0123456789',
				expectedKind: 'github_app_refresh',
				prefix: 'ghr_',
			},
		] as const

		for (const sample of samples) {
			const res = classifyGithubTokenFormat(sample.raw)
			expect(res.validPrefix).toBe(true)
			expect(res.kind).toBe(sample.expectedKind)
			expect(res.prefix).toBe(sample.prefix)
			expect(JSON.stringify(res)).not.toContain(sample.raw)
		}
	})

	it('detects April 2026 stateless ghs_APPID_JWT installation tokens (>40 chars)', () => {
		const statelessToken =
			'ghs_987654_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiI5ODc2NTQiLCJpYXQiOjE3NzcyNDgwMDB9.c2lnbmF0dXJlX2Jhc2U2NHVybF9lbmNvZGVk'
		const res = classifyGithubTokenFormat(statelessToken)

		expect(res.validPrefix).toBe(true)
		expect(res.kind).toBe('github_app_installation_stateless_jwt')
		expect(res.isStatelessJwtFormat).toBe(true)
		expect(res.appId).toBe('987654')
		expect(res.jwtSegmentCount).toBe(3)
		expect(res.exceedsLegacy40CharLimit).toBe(true)
		expect(JSON.stringify(res)).not.toContain(statelessToken)
	})

	it('flags unknown prefixes cleanly', () => {
		const unknown = 'bearer_not_a_github_token_secret_value'
		const res = classifyGithubTokenFormat(unknown)
		expect(res.validPrefix).toBe(false)
		expect(res.kind).toBe('unknown')
		expect(JSON.stringify(res)).not.toContain(unknown)
	})
})
