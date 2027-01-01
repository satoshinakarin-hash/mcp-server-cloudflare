import { z } from 'zod'

import type { McpRegistrationContext } from '../registration-context'

export interface GithubAuthRequiredEnv {
	GITHUB_TOKEN?: string
	GITHUB_API_URL?: string
}

export type GithubTokenKind =
	| 'pat_classic'
	| 'pat_fine_grained'
	| 'oauth_user'
	| 'github_app_user'
	| 'github_app_installation_legacy'
	| 'github_app_installation_stateless_jwt'
	| 'github_app_refresh'
	| 'unknown'

export interface ClassifiedGithubToken {
	validPrefix: boolean
	kind: GithubTokenKind
	prefix: string | null
	length: number
	maskedPreview: string
	isStatelessJwtFormat: boolean
	appId: string | null
	jwtSegmentCount: number | null
	exceedsLegacy40CharLimit: boolean
	recommendedUse: string
	samlSsoNote: string
}

const TOKEN_RULES: ReadonlyArray<{
	prefix: string
	kind: Exclude<
		GithubTokenKind,
		'github_app_installation_legacy' | 'github_app_installation_stateless_jwt' | 'unknown'
	>
	recommendedUse: string
	samlSsoNote: string
}> = [
	{
		prefix: 'github_pat_',
		kind: 'pat_fine_grained',
		recommendedUse:
			'Recommended for personal REST API & CLI HTTPS access with repository-scoped least-privilege permissions.',
		samlSsoNote:
			'Organizations enforcing SAML SSO require explicit SSO authorization or admin approval for fine-grained PATs.',
	},
	{
		prefix: 'ghp_',
		kind: 'pat_classic',
		recommendedUse:
			'Legacy personal access token (classic) for REST API & Git over HTTPS; prefer github_pat_ where supported.',
		samlSsoNote:
			'Must be explicitly authorized for each SAML SSO organization before accessing org resources.',
	},
	{
		prefix: 'gho_',
		kind: 'oauth_user',
		recommendedUse:
			'OAuth App user access token; GitHub recommends GitHub Apps (ghu_/ghs_) for tighter permission control.',
		samlSsoNote: 'Requires SAML SSO authorization when accessing SSO-protected organizations.',
	},
	{
		prefix: 'ghu_',
		kind: 'github_app_user',
		recommendedUse:
			'GitHub App user-to-server token acting on behalf of an authenticated user with fine-grained permissions.',
		samlSsoNote: 'Inherits user SAML SSO session authorization when granted for the organization.',
	},
	{
		prefix: 'ghr_',
		kind: 'github_app_refresh',
		recommendedUse:
			'GitHub App refresh token used only to mint fresh ghu_ user access tokens; never send directly as an API Bearer token.',
		samlSsoNote: 'Not used directly against org resources; exchanged at GitHub token endpoint.',
	},
]

const BASE64URL_SEGMENT_RE = /^[A-Za-z0-9_-]+$/

function maskToken(raw: string, matchedPrefix: string | null): string {
	const trimmed = raw.trim()
	if (trimmed.length <= 8) {
		return '***'
	}
	const head = matchedPrefix ?? trimmed.slice(0, 4)
	return `${head}*** (len=${trimmed.length})`
}

/**
 * Classifies a GitHub credential string strictly by prefix and structural format
 * (including the April 27, 2026 stateless `ghs_<APPID>_<JWT>` installation token rollout)
 * without ever echoing, logging, or transmitting the raw token value.
 */
export function classifyGithubTokenFormat(rawToken: string): ClassifiedGithubToken {
	const token = rawToken.trim()
	const length = token.length

	if (token.startsWith('ghs_')) {
		const rest = token.slice(4)
		const underscoreIdx = rest.indexOf('_')

		if (underscoreIdx > 0) {
			const appIdCandidate = rest.slice(0, underscoreIdx)
			const jwtCandidate = rest.slice(underscoreIdx + 1)
			const jwtParts = jwtCandidate.split('.')
			const validAppId = /^\d+$/.test(appIdCandidate)
			const validJwt =
				jwtParts.length === 3 &&
				jwtParts.every((seg) => seg.length > 0 && BASE64URL_SEGMENT_RE.test(seg))

			if (validAppId && validJwt) {
				return {
					validPrefix: true,
					kind: 'github_app_installation_stateless_jwt',
					prefix: 'ghs_',
					length,
					maskedPreview: `ghs_${appIdCandidate}_<JWT>*** (len=${length})`,
					isStatelessJwtFormat: true,
					appId: appIdCandidate,
					jwtSegmentCount: 3,
					exceedsLegacy40CharLimit: length > 40,
					recommendedUse:
						'Stateless GitHub App installation token (ghs_APPID_JWT, rolled out starting April 27, 2026) for server-to-server API & GitHub Actions cross-repo automation. Ensure callers do NOT enforce a 40-character token length cap.',
					samlSsoNote:
						'GitHub App installations are authorized at installation time by org owners; no per-user SAML PAT authorization step.',
				}
			}
		}

		return {
			validPrefix: true,
			kind: 'github_app_installation_legacy',
			prefix: 'ghs_',
			length,
			maskedPreview: maskToken(token, 'ghs_'),
			isStatelessJwtFormat: false,
			appId: null,
			jwtSegmentCount: null,
			exceedsLegacy40CharLimit: length > 40,
			recommendedUse:
				'GitHub App installation access token (classic 40-char format or non-JWT ghs_ token) for server-to-server API & Actions workflows.',
			samlSsoNote:
				'GitHub App installations are authorized at installation time by org owners; no per-user SAML PAT authorization step.',
		}
	}

	for (const rule of TOKEN_RULES) {
		if (token.startsWith(rule.prefix)) {
			return {
				validPrefix: true,
				kind: rule.kind,
				prefix: rule.prefix,
				length,
				maskedPreview: maskToken(token, rule.prefix),
				isStatelessJwtFormat: false,
				appId: null,
				jwtSegmentCount: null,
				exceedsLegacy40CharLimit: length > 40,
				recommendedUse: rule.recommendedUse,
				samlSsoNote: rule.samlSsoNote,
			}
		}
	}

	return {
		validPrefix: false,
		kind: 'unknown',
		prefix: null,
		length,
		maskedPreview: maskToken(token, null),
		isStatelessJwtFormat: false,
		appId: null,
		jwtSegmentCount: null,
		exceedsLegacy40CharLimit: length > 40,
		recommendedUse:
			'Unrecognized prefix. Expected one of: github_pat_, ghp_, gho_, ghu_, ghs_ (or ghs_APPID_JWT), ghr_.',
		samlSsoNote: 'Verify credential origin before sending to api.github.com.',
	}
}

const GithubRateLimitSchema = z.object({
	resources: z.object({
		core: z.object({
			limit: z.number(),
			remaining: z.number(),
			used: z.number(),
			reset: z.number(),
		}),
	}),
})

const GithubUserSchema = z.object({
	login: z.string(),
	id: z.number(),
	type: z.string(),
})

/**
 * Registers GitHub authentication & token-format verification tools.
 */
export function registerGithubAuthTools<Env extends GithubAuthRequiredEnv>(
	context: McpRegistrationContext<Env>
) {
	context.registerTool(
		'github_classify_token_format',
		{
			description:
				'Classify a GitHub token by prefix and structural format (ghp_, github_pat_, gho_, ghu_, ghs_ classic 40-char vs April 2026 stateless ghs_APPID_JWT, and ghr_) locally with zero network calls and automatic secret masking.',
			inputSchema: z.object({
				token: z
					.string()
					.min(1)
					.describe(
						'GitHub token string (or sample token) to inspect locally; output is strictly masked'
					),
			}),
			annotations: {
				title: 'Classify GitHub token format',
				readOnlyHint: true,
			},
		},
		async ({ token }) => {
			const classified = classifyGithubTokenFormat(token)
			return {
				content: [{ type: 'text', text: JSON.stringify(classified, null, 2) }],
			}
		}
	)

	context.registerTool(
		'github_verify_api_auth',
		{
			description:
				'Verify live GitHub REST API authentication, token type, OAuth scopes / fine-grained permissions headers, SAML SSO header indicators, and core rate-limit quota using GITHUB_TOKEN env binding or an optional token override.',
			inputSchema: z.object({
				token: z
					.string()
					.min(1)
					.optional()
					.describe('Optional GitHub token override (defaults to GITHUB_TOKEN Worker secret)'),
				apiUrl: z
					.string()
					.url()
					.optional()
					.describe('GitHub REST API base URL (defaults to https://api.github.com)'),
			}),
			annotations: {
				title: 'Verify GitHub REST API authentication',
				readOnlyHint: true,
			},
		},
		async ({ token, apiUrl }) => {
			const activeToken = token ?? context.env.GITHUB_TOKEN
			const baseUrl = (apiUrl ?? context.env.GITHUB_API_URL ?? 'https://api.github.com').replace(
				/\/+$/,
				''
			)

			if (!activeToken) {
				return {
					isError: true,
					content: [
						{
							type: 'text',
							text: 'Missing token argument and GITHUB_TOKEN environment secret. Configure GITHUB_TOKEN via `wrangler secret put GITHUB_TOKEN` or pass a token.',
						},
					],
				}
			}

			const formatInfo = classifyGithubTokenFormat(activeToken)
			if (formatInfo.kind === 'github_app_refresh') {
				return {
					isError: true,
					content: [
						{
							type: 'text',
							text: 'ghr_ is a GitHub App refresh token and cannot be used directly as a REST API Bearer token.',
						},
					],
				}
			}

			const headers: Record<string, string> = {
				Accept: 'application/vnd.github+json',
				Authorization: `Bearer ${activeToken.trim()}`,
				'User-Agent':
					'mcp-server-cloudflare (erc918-rpc; +https://github.com/cloudflare/mcp-server-cloudflare)',
				'X-GitHub-Api-Version': '2022-11-28',
			}

			const rateRes = await fetch(`${baseUrl}/rate_limit`, { method: 'GET', headers })
			const oauthScopes = rateRes.headers.get('x-oauth-scopes')
			const acceptedPerms = rateRes.headers.get('x-accepted-github-permissions')
			const githubSso = rateRes.headers.get('x-github-sso')
			const authExpiration = rateRes.headers.get('github-authentication-token-expiration')

			if (!rateRes.ok) {
				return {
					isError: true,
					content: [
						{
							type: 'text',
							text: JSON.stringify(
								{
									authenticated: false,
									httpStatus: rateRes.status,
									tokenFormat: formatInfo,
									githubSsoHeader: githubSso,
								},
								null,
								2
							),
						},
					],
				}
			}

			const rateJson = GithubRateLimitSchema.safeParse(await rateRes.json())

			// Installation tokens (ghs_) represent an app installation rather than a /user account
			let identity: Record<string, unknown> | null = null
			if (
				formatInfo.kind !== 'github_app_installation_legacy' &&
				formatInfo.kind !== 'github_app_installation_stateless_jwt'
			) {
				const userRes = await fetch(`${baseUrl}/user`, { method: 'GET', headers })
				if (userRes.ok) {
					const parsedUser = GithubUserSchema.safeParse(await userRes.json())
					if (parsedUser.success) {
						identity = parsedUser.data
					}
				}
			}

			return {
				content: [
					{
						type: 'text',
						text: JSON.stringify(
							{
								authenticated: true,
								apiUrl: baseUrl,
								tokenFormat: formatInfo,
								identity,
								oauthScopes: oauthScopes
									? oauthScopes
											.split(',')
											.map((s) => s.trim())
											.filter(Boolean)
									: [],
								acceptedPermissionsHeader: acceptedPerms,
								tokenExpiration: authExpiration,
								samlSsoHeader: githubSso,
								coreRateLimit: rateJson.success ? rateJson.data.resources.core : null,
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
