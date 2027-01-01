import { createPublicMcpApp } from '@repo/mcp-common/src/mcp-app'
import { registerErc918Tools } from '@repo/mcp-common/src/shared-tools/erc918-rpc.tools'
import { registerGithubAuthTools } from '@repo/mcp-common/src/shared-tools/github-auth.tools'

import type { CloudflareMcpHandler } from '@repo/mcp-common/src/server'
import type { Env } from './erc918-rpc.context'

const STATIC_HOSTNAMES = ['erc918-rpc.local'] as const
const TRUSTED_WORKERS_DEV_RE =
	/^mcp-cloudflare-erc918-rpc(?:-[a-z0-9-]+)?(?:\.[a-z0-9-]+)+\.workers\.dev$/i

function extractHostname(hostHeader: string | null): string | null {
	if (!hostHeader) return null
	try {
		return new URL(`http://${hostHeader}`).hostname.toLowerCase()
	} catch {
		return null
	}
}

function buildAppForHostnames(hostnames: readonly string[]) {
	return createPublicMcpApp<Env>({
		serverId: 'erc918-rpc',
		serviceHostnames: hostnames,
		register(context) {
			registerErc918Tools(context)
			registerGithubAuthTools(context)
		},
	})
}

const defaultApp = buildAppForHostnames(STATIC_HOSTNAMES)

function resolveApp(request: Request, env: Env) {
	const extra = new Set<string>()
	if (env.MCP_SERVICE_HOSTNAME) {
		extra.add(env.MCP_SERVICE_HOSTNAME.toLowerCase())
	}
	const reqHost = extractHostname(request.headers.get('Host')) ?? new URL(request.url).hostname
	if (reqHost && TRUSTED_WORKERS_DEV_RE.test(reqHost)) {
		extra.add(reqHost.toLowerCase())
	}
	const originHeader = request.headers.get('Origin')
	if (originHeader) {
		try {
			const originHost = new URL(originHeader).hostname.toLowerCase()
			if (TRUSTED_WORKERS_DEV_RE.test(originHost)) {
				extra.add(originHost)
			}
		} catch {
			// Let downstream MCP origin validation reject malformed Origins
		}
	}

	if (extra.size === 0) {
		return defaultApp
	}
	return buildAppForHostnames([...STATIC_HOSTNAMES, ...extra])
}

export const mcpHandler: CloudflareMcpHandler<Env> = {
	fetch(request, env, ctx) {
		return resolveApp(request, env).mcpHandler.fetch(request, env, ctx)
	},
}

export default {
	fetch(request: Request, env: Env, ctx: ExecutionContext) {
		return resolveApp(request, env).worker.fetch(request, env, ctx)
	},
}
