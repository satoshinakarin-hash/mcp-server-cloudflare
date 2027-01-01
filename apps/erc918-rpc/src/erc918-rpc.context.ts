export interface Env {
	ENVIRONMENT: 'development' | 'staging' | 'production'
	MCP_SERVER_NAME: string
	MCP_SERVER_VERSION: string
	ERC918_RPC_URL?: string
	ERC918_CONTRACT_ADDRESS?: string
	GITHUB_TOKEN?: string
	GITHUB_API_URL?: string
	MCP_SERVICE_HOSTNAME?: string
	MCP_METRICS: AnalyticsEngineDataset
	SENTRY_ACCESS_CLIENT_ID?: string
	SENTRY_ACCESS_CLIENT_SECRET?: string
	GIT_HASH?: string
	SENTRY_DSN?: string
}
