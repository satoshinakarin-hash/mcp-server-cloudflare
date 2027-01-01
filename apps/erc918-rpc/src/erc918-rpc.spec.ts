import { env } from 'cloudflare:test'

import { testStatelessMcpApp } from '@repo/mcp-common/src/test/stateless-app'

import { mcpHandler } from './erc918-rpc.app'

import type { Env } from './erc918-rpc.context'

testStatelessMcpApp<Env>({
	name: 'ERC-918 RPC & GitHub Auth',
	handler: mcpHandler,
	env: env as unknown as Env,
	url: 'https://erc918-rpc.local',
	expectedTools: [
		'erc918_get_state',
		'erc918_verify_pow',
		'erc918_compute_retarget',
		'erc_detect_interfaces',
		'erc_read_extensions',
		'github_classify_token_format',
		'github_verify_api_auth',
	],
	expectedPrompts: [],
})
