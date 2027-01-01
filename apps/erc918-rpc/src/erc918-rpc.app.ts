import { createPublicMcpApp } from '@repo/mcp-common/src/mcp-app'
import { registerErc918Tools } from '@repo/mcp-common/src/shared-tools/erc918-rpc.tools'

import type { Env } from './erc918-rpc.context'

const app = createPublicMcpApp<Env>({
	serverId: 'erc918-rpc',
	serviceHostnames: ['erc918-rpc.local'],
	register(context) {
		registerErc918Tools(context)
	},
})

export const mcpHandler = app.mcpHandler

export default app.worker
