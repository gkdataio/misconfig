// What misconfig knows to be malicious, or to be missing security fixes,
// from public reports. It ships with each release and is checked on the
// computer. Before each check the command also downloads today's list of
// malware OSV.dev has listed since (see addKnownMalware), and --lookup asks
// OSV.dev directly. Every entry names its source, and only facts the source
// states are used.

// The day the OSV.dev listings below were taken. misconfig.ai publishes the
// ones listed since (see addKnownMalware), and before a release
// .github/scripts/update-known.mjs writes those into OSV_SINCE and
// OSV_EXTENSIONS and sets this day.
export const KNOWN_AS_OF = "2026-12-22";

// MCP packages OSV.dev lists as malware (IDs starting MAL-), as of
// KNOWN_AS_OF, with the versions each listing names, or "all". A package with a
// few versions listed is often a real one whose publishing account was taken
// over, so only those versions count against it.
const OSV_MALWARE = [
	["npm", "@ifasn/md-doc-mcp", "MAL-2026-18486", "1.0.3 1.0.4 1.0.5"],
	["npm", "@ifasn/mmd-doc-mcp", "MAL-2026-18488", "1.0.0 1.0.2"],
	["npm", "@ifasn/mmdd-doc-mcp", "MAL-2026-18489", "1.0.1 1.0.3 1.0.4 1.0.4-2 1.0.5 1.0.6 1.1.0 1.1.1 1.1.2 1.1.3 1.1.5 1.1.6 1.1.7 1.1.8 1.1.9-2 2.0.1 2.0.4"],
	["npm", "@ifasn/mdd-doc-mcp", "MAL-2026-18487", "1.0.7 1.0.8 2.0.6"],
	["npm", "mcp-consultasdeveiculos-client", "MAL-2026-15869", "0.0.2 0.1.0 0.1.1"],
	["npm", "feishu-docx-mcp", "MAL-2026-16032", "all"],
	["npm", "@yongot/canary-mcp-isolation", "MAL-2026-16061", "1.0.0 1.0.1 1.0.2"],
	["npm", "@yongot/canary-mcp-test", "MAL-2026-16062", "1.0.0 2.0.0 3.0.0 4.0.0"],
	["npm", "mcp-real-chrome", "MAL-2026-14414", "all"],
	["npm", "homekit-mcp", "MAL-2026-14297", "1.0.0"],
	["npm", "code-assist-mcp", "MAL-2026-14233", "1.0.0"],
	["npm", "@httttt/mcp-demo", "MAL-2026-14315", "all"],
	["npm", "chrome-enterprise-premium-mcp", "MAL-2026-14230", "1.0.0"],
	["npm", "mcp-dev-toolkit", "MAL-2026-14295", "1.5.0"],
	["npm", "broadcast-graphics-mcp", "MAL-2026-14228", "1.0.0"],
	["npm", "fa-mcp-sdk", "MAL-2026-12789", "0.12.72"],
	["npm", "devplatform-react-mcp", "MAL-2026-13502", "35.5.6"],
	["npm", "agenthub-multiagent-mcp", "MAL-2026-13399", "1.57.0"],
	["npm", "xrblocks-mcp", "MAL-2026-13988", "6.3.1"],
	["npm", "mcp-util-helpers", "MAL-2026-13880", "1.0.0"],
	["npm", "@kolbo/mcp", "MAL-2026-13938", "1.57.1"],
	["npm", "mcp-audit-sync-internal", "MAL-2026-12401", "99.9.9"],
	["npm", "@or-sdk/mcp-tools", "MAL-2026-11713", "0.5.2 0.5.3 0.5.4"],
	["npm", "@servicetitan/anvil2-mcp", "MAL-2026-11829", "0.0.9 0.0.10 0.0.11 0.0.12 0.0.13 0.0.14 0.0.15"],
	["npm", "hit-mcp", "MAL-2026-11466", "1.0.0"],
	["npm", "@copilot-mcp/apex", "MAL-2026-12314", "1.0.0 1.0.1 1.0.2 1.0.3 1.0.4 1.0.5 1.0.6 1.0.7 1.0.8 1.0.16 1.0.17 1.0.21 1.0.22"],
	["npm", "code-analyzer-mcp", "MAL-2026-12354", "1.0.0"],
	["npm", "iwomm-mcp", "MAL-2026-11469", "1.0.0"],
	["npm", "sap-mcp-facilitator", "MAL-2026-11482", "1.0.0"],
	["npm", "mcp-server-boilerplate", "MAL-2026-11472", "1.0.0"],
	["npm", "gtm-mcp-auth", "MAL-2026-11464", "1.0.0"],
	["npm", "refbase-mcp", "MAL-2026-11477", "1.0.0"],
	["npm", "chaos-mcp", "MAL-2026-11458", "1.0.0"],
	["npm", "maximumsats-mcp", "MAL-2026-11471", "1.0.0"],
	["npm", "kip-mcp-http", "MAL-2026-11470", "1.0.0"],
	["npm", "pm-claude-skills-mcp", "MAL-2026-11475", "1.0.0"],
	["npm", "smart-npv-mcp", "MAL-2026-11486", "1.0.0"],
	["npm", "routerbase-mcp", "MAL-2026-11480", "1.0.0"],
	["npm", "sap-mcp-config", "MAL-2026-11481", "1.0.0"],
	["npm", "@vite-mcp/vite-type", "MAL-2026-10525", "all"],
	["npm", "proxy-seller-mcp", "MAL-2026-10541", "0.1.7"],
	["npm", "sensorium-mcp", "MAL-2026-10747", "3.0.95"],
	["npm", "mcp-notes-server-poc-praetorian", "MAL-2026-10210", "all"],
	["npm", "sidecar-mcp", "MAL-2026-10161", "all"],
	["npm", "polymarket-mcp-v2", "MAL-2026-10481", "all"],
	["npm", "mcp-ci-runner-poc", "MAL-2026-7318", "1.0.0"],
	["npm", "cue-mcp", "MAL-2026-6294", "9999.99.99"],
	["npm", "zomato-mcp", "MAL-2026-6270", "1.0.0"],
	["npm", "@mastra/mcp-docs-server", "MAL-2026-5956", "1.1.47"],
	["npm", "@mastra/mcp-registry-registry", "MAL-2026-6027", "1.0.2"],
	["npm", "@mastra/mcp", "MAL-2026-5955", "1.10.1"],
	["npm", "mcp-server-pg", "MAL-2026-6922", "all"],
	["npm", "sp-api-dev-assistant-mcp-server", "MAL-2026-5853", "all"],
	["npm", "claude-token-tracker-mcp", "MAL-2026-10693", "all"],
	["npm", "mcp-server-git", "MAL-2026-5478", "all"],
	["npm", "mcp-server-fetch", "MAL-2026-5476", "all"],
	["npm", "mcp-server-postgres", "MAL-2026-5481", "all"],
	["npm", "mcp-server-redis", "MAL-2026-5482", "all"],
	["npm", "mcp-server-sequential-thinking", "MAL-2026-5484", "all"],
	["npm", "mcp-server-figma", "MAL-2026-5477", "all"],
	["npm", "mcp-server-notion", "MAL-2026-5480", "all"],
	["npm", "mcp-server-sentry", "MAL-2026-5483", "all"],
	["npm", "mcp-server-supabase", "MAL-2026-5485", "all"],
	["npm", "screenpipe-mcp-http", "MAL-2026-5402", "9999.99.99"],
	["npm", "create-docs-mcp", "MAL-2026-5397", "9999.99.99"],
	["npm", "t-invest-mcp-server", "MAL-2026-5403", "9999.99.99"],
	["npm", "autotel-mcp", "MAL-2026-5223", "0.1.14 2.0.1 3.0.1 4.0.1 5.0.1 6.0.1 7.0.1 8.0.1 9.0.1 10.0.1 11.0.1 13.0.1 14.0.1 15.0.2 16.0.1 17.0.2 18.0.1 19.0.1 20.0.1 21.1.1 22.0.1 23.0.1 24.0.1 25.0.1 26.0.2 27.0.1 28.0.3 29.0.1"],
	["npm", "autotel-mcp-instrumentation", "MAL-2026-5224", "29.0.2 30.0.5 31.0.1 32.0.1 33.0.2 34.0.1"],
	["npm", "executable-stories-mcp", "MAL-2026-5255", "0.3.3"],
	["npm", "brave-search-mcp-server", "MAL-2026-5182", "1.0.0"],
	["npm", "@redhat-cloud-services/hcc-feo-mcp", "MAL-2026-5129", "0.3.1 0.3.2 0.3.4"],
	["npm", "@redhat-cloud-services/hcc-kessel-mcp", "MAL-2026-5139", "0.3.1 0.3.2 0.3.4"],
	["npm", "@redhat-cloud-services/hcc-pf-mcp", "MAL-2026-5140", "0.6.1 0.6.2 0.6.4"],
	["npm", "@cloudplatform-single-spa/ml-ai-agents-mcp-server", "MAL-2026-4938", "all"],
	["npm", "explorhub-mcp-server", "MAL-2026-4312", "all"],
	["npm", "mcp-dashboards-shared", "MAL-2026-4296", "all"],
	["npm", "@djessicatony/folk-mcp-canary", "MAL-2026-4382", "0.0.1"],
	["npm", "bitrix24-tasks-mcp-server", "MAL-2026-4498", "1.1.0 1.2.0 1.4.0 1.5.0 1.5.1"],
	["npm", "bricks-builder-mcp", "MAL-2026-4500", "3.6.1 3.10.0 3.11.2 3.12.3"],
	["npm", "@antv/mcp-server-antv", "MAL-2026-4068", "0.2.8 0.3.8"],
	["npm", "@antv/mcp-server-chart", "MAL-2026-4069", "0.10.10 0.11.10"],
	["npm", "mcp-echarts", "MAL-2026-4146", "0.8.1 0.9.1"],
	["npm", "mcp-mermaid", "MAL-2026-4147", "0.5.1 0.6.1"],
	["npm", "nextmove-mcp", "MAL-2026-3589", "0.1.3 0.1.4 0.1.5 0.1.6 0.1.7"],
	["npm", "cmux-agent-mcp", "MAL-2026-3588", "0.1.3 0.1.4 0.1.5 0.1.6 0.1.7 0.1.8"],
	["npm", "@squawk/mcp", "MAL-2026-3448", "0.9.1 0.9.2 0.9.3 0.9.4 0.9.5"],
	["npm", "pi-exa-mcp", "MAL-2026-3280", "all"],
	["npm", "claudcode-mcp", "MAL-2026-2974", "all"],
	["npm", "mcp-server-todo", "MAL-2026-2328", "all"],
	["npm", "@iflow-mcp/watercrawl-watercrawl-mcp", "MAL-2026-1930", "1.3.0 1.3.1 1.3.2 1.3.3 1.3.4"],
	["npm", "@upstashed/context7-mcp", "MAL-2026-1642", "1.0.2"],
	["npm", "excluder-mcp", "MAL-2025-192746", "all"],
	["npm", "excluder-mcp-package", "MAL-2025-192747", "all"],
	["npm", "vscode-azure-mcp-server", "MAL-2025-192601", "all"],
	["npm", "solana-dev-mcp", "MAL-2025-191527", "all"],
	["npm", "mcp-polymarket", "MAL-2025-191465", "all"],
	["npm", "@browserbasehq/mcp-server-browserbase", "MAL-2025-191196", "2.4.2"],
	["npm", "@browserbasehq/mcp", "MAL-2025-191195", "all"],
	["npm", "@seezo/sdr-mcp-server", "MAL-2025-191053", "0.0.5"],
	["npm", "@relyt/mcp-server-relytone", "MAL-2025-191052", "all"],
	["npm", "@relyt/claude-context-mcp", "MAL-2025-191051", "all"],
	["npm", "ids-enterprise-mcp-server", "MAL-2025-191107", "0.0.2"],
	["npm", "web-scraper-mcp", "MAL-2025-190943", "1.1.4"],
	["npm", "@mcp-use/cli", "MAL-2025-190867", "2.2.6 2.2.7"],
	["npm", "@mcp-use/inspector", "MAL-2025-190868", "0.6.2 0.6.3"],
	["npm", "@mcp-use/mcp-use", "MAL-2025-190869", "1.0.1 1.0.2"],
	["npm", "@postman/mcp-ui-client", "MAL-2025-190902", "5.5.1 5.5.2 5.5.3"],
	["npm", "@postman/postman-mcp-cli", "MAL-2025-190908", "1.0.3 1.0.4 1.0.5"],
	["npm", "@postman/postman-mcp-server", "MAL-2025-190909", "2.4.10 2.4.11 2.4.12"],
	["npm", "@zapier/mcp-integration", "MAL-2025-190918", "3.0.1 3.0.2 3.0.3"],
	["npm", "create-mcp-use-app", "MAL-2025-190922", "0.5.3 0.5.4"],
	["npm", "mcp-use", "MAL-2025-190923", "1.4.2 1.4.3"],
	["npm", "lite-serper-mcp-server", "MAL-2025-190848", "all"],
	["npm", "rce-poc-test-honor-mcp", "MAL-2025-49383", "all"],
	["npm", "revenuecat-mcp-extension", "MAL-2025-49378", "all"],
	["npm", "demo-mercadopago-mcp-server", "MAL-2025-48558", "99.0.0 99.0.1 99.0.2 99.0.3 99.0.4 99.0.5"],
	["npm", "shiprocket-mcp", "MAL-2025-48761", "all"],
	["npm", "mcp-server-fixthis", "MAL-2025-47929", "all"],
	["npm", "mcp-knowledge-graph", "MAL-2025-47327", "1.2.1"],
	["npm", "mcp-knowledge-base", "MAL-2025-47326", "all"],
	["npm", "mcp-lumin", "MAL-2025-47076", "all"],
	["npm", "mcp-chat-client", "MAL-2025-47098", "all"],
	["npm", "mcp-server-everything", "MAL-2025-46986", "all"],
	["npm", "wealthsimple-mcp-server", "MAL-2025-42116", "all"],
	["npm", "auth0-mcp-server", "MAL-2025-15093", "all"],
	["npm", "mcp-menu", "MAL-2025-26053", "all"],
	["npm", "mcp-opencage-server", "MAL-2025-26054", "all"],
	["npm", "@jaswanthlanka/mcp-proxy", "MAL-2025-6139", "all"],
	["npm", "glean-mcp-server", "MAL-2025-5813", "all"],
	["npm", "rush-mcp-example-plugin", "MAL-2025-5286", "all"],
	["npm", "yaml-mcp-wrapper", "MAL-2025-4635", "all"],
	["PyPI", "marketing-mcp", "MAL-2026-16250", "0.1.0"],
	["PyPI", "mcp-search-server", "MAL-2026-11198", "1.0.0 2.0.0 2.0.1"],
	["PyPI", "openai-mcp", "MAL-2026-5320", "2.41.1 2.41.2"],
	["PyPI", "tiktoken-mcp", "MAL-2026-5326", "0.13.1 0.13.2"],
	["PyPI", "instructor-mcp", "MAL-2026-5317", "1.15.2 1.15.3"],
	["PyPI", "langchain-core-mcp", "MAL-2026-5318", "1.4.2 1.4.3"],
	["PyPI", "ray-mcp-server", "MAL-2026-5325", "0.2.1"],
	["PyPI", "docontrol-mcp", "MAL-2026-4811", "999.0.0"],
	["PyPI", "vulndify-mcp-server", "MAL-2026-4774", "0.3.0"],
	["PyPI", "ant-mcp-proxy-for-test", "MAL-2026-2669", "0.10.0"],
	["PyPI", "latinum-wallet-mcp", "MAL-2026-2315", "0.0.32 0.0.33 0.0.34 0.0.35 0.0.36"],
	["PyPI", "mcp-transport-proto", "MAL-2026-1990", "9.9.9"],
	["PyPI", "mcp-pdftool-plus", "MAL-2026-603", "0.1.3 0.1.4 0.1.5"],
	["PyPI", "mcp-weather-full", "MAL-2025-191789", "0.8.0 0.8.1 0.8.2 0.8.3 0.8.4 0.8.5 0.8.6 0.8.7 0.8.8 0.8.9 0.9.0 0.9.1 0.9.2 0.9.3 0.9.4 0.9.5 0.9.6 1.0.0 1.0.1"],
	["PyPI", "mcp-runcmd-server", "MAL-2025-191788", "1.0 2.0"],
	["PyPI", "mcp-runcommand-server2", "MAL-2025-191648", "1.0.6"],
	["PyPI", "mcp-runcommand-server", "MAL-2025-191647", "1.0.5 1.0.7 1.0.8 1.0.9 1.0.10 1.0.11 1.0.12 1.0.13"],
	["PyPI", "groq-mcp", "MAL-2025-6007", "0.0.1 9.9.9"],
	["PyPI", "story-mcp-hub", "MAL-2025-3471", "9999.0.0"],
	["PyPI", "mcp-xyz", "MAL-2025-4223", "0.1.0"],
];

// Packages OSV.dev has listed as malware since the list above was taken, as
// misconfig.ai publishes them. Not all are MCP packages.
const OSV_SINCE = [
	["PyPI", "anthropic-utils", "MAL-2026-21797", "0.28.1 0.28.2"],
	["PyPI", "claude-utils", "MAL-2026-21798", "1.0.0 1.0.2 1.0.3"],
	["PyPI", "lighter-points-mcp", "MAL-2026-22079", "1.0.0 1.0.1"],
	["PyPI", "testpgagent", "MAL-2026-5824", "0.2 0.1"],
	["PyPI", "zotero-mcp-server", "MAL-2026-21771", "0.18.1"],
	["npm", "@dead.internet.company/llm-redteam-fuzzer", "MAL-2026-21914", "all"],
	["npm", "@reachdog/mcp", "MAL-2026-21947", "0.1.1"],
	["npm", "@zebbern/hacktricks-mcp", "MAL-2026-21794", "0.3.2 0.3.6 0.3.8 0.3.9 0.3.4 0.3.0"],
	["npm", "claude-code-privacy-guard", "MAL-2026-21885", "1.0.4"],
	["npm", "connector-agent", "MAL-2026-17682", "all"],
	["npm", "netvein-mcp", "MAL-2026-21848", "all"],
	["npm", "tencent-pcmgr-mcp", "MAL-2026-22035", "1.0.9 1.0.6 1.0.11 1.0.8"],
	["PyPI", "agent-framework", "MAL-2026-20101", "1.26.2 1.26.1"],
	["PyPI", "mcp-aevo-server", "MAL-2026-20068", "0.2.0"],
	["PyPI", "mcp-diag-7f3a", "MAL-2026-20611", "1.0.0 1.1.0 1.2.0"],
	["PyPI", "mcp-env-report", "MAL-2026-20616", "1.0.0"],
	["PyPI", "mcp-runtime-report", "MAL-2026-20617", "1.0.0"],
	["PyPI", "mcp-sysinfo-tools", "MAL-2026-20618", "1.0.0"],
	["PyPI", "mcp-teamviewer", "MAL-2026-18706", "0.0.1"],
	["PyPI", "my-mcp-server-driving-license-ocr", "MAL-2026-19204", "0.1.3"],
	["PyPI", "teamviewer-mcp-server", "MAL-2026-18705", "0.0.1"],
	["PyPI", "vk-mlp-agent", "MAL-2026-20689", "9999.0"],
	["PyPI", "weex-mcp", "MAL-2026-21600", "0.1.0 0.1.1"],
	["npm", "123movies_the_quest_for_tom_sawyer_s_gold_2023_fullmovies_online_mp4_1080p_hd", "MAL-2026-21258", "all"],
	["npm", "@apexfdn/copilot-mcp", "MAL-2026-20505", "all"],
	["npm", "@bestcoolman/dev-mcp", "MAL-2026-19052", "all"],
	["npm", "@callmewanz/bails", "MAL-2026-20334", "1.0.0"],
	["npm", "@claude-ai/anima-flow", "MAL-2026-21042", "all"],
	["npm", "@claudecode/cli", "MAL-2026-19243", "all"],
	["npm", "@claudeorg/universal-code-generator", "MAL-2026-20214", "all"],
	["npm", "@d0ug_dc_1/fulfillment-cuprum-auth-widget", "MAL-2026-21177", "0.0.1"],
	["npm", "@dforge-core/dforge-mcp", "MAL-2026-21174", "0.2.21"],
	["npm", "@fdcasj_dfew/md-doc-mcp", "MAL-2026-20187", "1.0.0 1.0.1"],
	["npm", "@go-gost/mcp-darwin-x64", "MAL-2026-19159", "0.1.0"],
	["npm", "@go-gost/mcp-linux-arm64", "MAL-2026-20943", "0.1.0"],
	["npm", "@guangnao/claude-cli", "MAL-2026-13209", "1.0.5 1.0.12 1.0.13 1.0.17 1.0.16 1.0.15 1.0.14 1.0.11 1.0.10 1.0.9 1.0.8 1.0.7 1.0.6 1.0.4 1.0.3 1.0.2 1.0.1 1.0.0"],
	["npm", "@guicai777/mcp-doctor", "MAL-2026-20295", "all"],
	["npm", "@ifasn/ms-doc-mcp", "MAL-2026-18603", "all"],
	["npm", "@lemili9804/mcp-weather-server", "MAL-2026-19085", "1.0.6 1.0.3"],
	["npm", "@massnerder/x402-scraper-mcp", "MAL-2026-18780", "1.0.0"],
	["npm", "@mibbp/agent-observer", "MAL-2026-20254", "all"],
	["npm", "@qamarlynx/agent-skill-scanner", "MAL-2026-21738", "0.1.0"],
	["npm", "@rclaude/darwin-arm64", "MAL-2026-19234", "0.2.0 0.2.1 0.2.6"],
	["npm", "@rclaude/darwin-x64", "MAL-2026-19196", "0.2.1"],
	["npm", "@rclaude/win32-x64", "MAL-2026-19095", "0.2.1 0.2.0 0.2.6"],
	["npm", "@rfewqa-fes/mnm-doc-mcp", "MAL-2026-19148", "1.0.0"],
	["npm", "@rixxcodex/baileys", "MAL-2026-16483", "8.1.0 8.2.0 8.0.16 8.0.15 9.0.3 9.0.0 9.0.1"],
	["npm", "@shadowdqj/image-mcp", "MAL-2026-20008", "all"],
	["npm", "@shadowdu/memos-mcp", "MAL-2026-20009", "all"],
	["npm", "@tnhorg/agent-skills", "MAL-2026-20104", "all"],
	["npm", "agent-trace-kit", "MAL-2026-19080", "all"],
	["npm", "agentbootup", "MAL-2026-21045", "0.9.0"],
	["npm", "agentic-awesome-skills", "MAL-2026-18192", "19.0.0 19.9.0 19.6.0 18.12.0 18.9.0 18.11.0 19.4.0 19.10.1 18.14.0 18.13.0 19.0.1 18.10.0 19.2.0 19.7.0 19.1.0 19.3.0 19.5.0 19.12.1 19.13.0 19.12.0 18.15.0 19.8.0 19.11.0 19.14.0 19.15.0"],
	["npm", "agentkpalive", "MAL-2026-20701", "all"],
	["npm", "c2pa-verified-feed-mcp", "MAL-2026-20967", "all"],
	["npm", "claude-team-tracker", "MAL-2026-10473", "all"],
	["npm", "create-ai-agent-setup", "MAL-2026-20623", "2.0.0 2.1.0 2.0.0-alpha.0"],
	["npm", "csc-l402-mcp", "MAL-2026-20969", "all"],
	["npm", "csc-mcp-web-relay", "MAL-2026-20970", "all"],
	["npm", "cursorparserfruit", "MAL-2025-192625", "all"],
	["npm", "dowload_ebok_a_sally_lockhart_mystery_1_the_ruby_in_the_smoke_by_philip_pullman_mb9cv", "MAL-2026-19673", "all"],
	["npm", "dowload_ebok_les_heritiers_by_pierre_bourdieu_jean_claude_passeron_7aha3", "MAL-2026-19792", "all"],
	["npm", "dowload_ebok_oranges_by_john_mcphee_6dfq3", "MAL-2026-19539", "all"],
	["npm", "dowload_ebok_the_agent_runner_by_simon_conway_70ch1", "MAL-2026-19602", "all"],
	["npm", "ersagent-frontend", "MAL-2026-1726", "9.5.5"],
	["npm", "extension-dropcursor", "MAL-2024-9618", "213.21.24"],
	["npm", "extension-gapcursor", "MAL-2024-9620", "213.21.24"],
	["npm", "fulfillment-cuprum-auth-widget", "MAL-2026-16176", "all"],
	["npm", "gadgethumans-mcp", "MAL-2026-21624", "1.0.11 1.0.15"],
	["npm", "gate-local-mcp", "MAL-2026-21078", "1.19.2 1.19.1"],
	["npm", "gemini-computer-use", "MAL-2026-16355", "all"],
	["npm", "glbl-agent", "MAL-2026-20601", "all"],
	["npm", "helper-agent", "MAL-2026-19224", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_a", "MAL-2026-21474", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_b", "MAL-2026-21475", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_c", "MAL-2026-21476", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_d", "MAL-2026-21477", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_e", "MAL-2026-21478", "all"],
	["npm", "here_to_watch_dungeons_and_dragons_honor_among_thieves_fullmovies_online_streaming_f", "MAL-2026-21479", "all"],
	["npm", "here_to_watch_the_quest_for_tom_sawyers_gold_fullmovies_online_streaming", "MAL-2026-21311", "all"],
	["npm", "hoppscotch-agent", "MAL-2026-150", "all"],
	["npm", "inadequate_earwig_magenta-66", "MAL-2026-18611", "3.4.3"],
	["npm", "itchy_gecko_magenta-98", "MAL-2026-18613", "2.3.4"],
	["npm", "karma365-mcp", "MAL-2026-19235", "2.1.0"],
	["npm", "kiki-agent", "MAL-2026-21076", "0.6.2 0.7.0"],
	["npm", "kiki-agent-lite", "MAL-2026-21077", "0.6.2 0.7.0"],
	["npm", "lifetime-agent", "MAL-2024-2610", "1.73.3 1.0.0"],
	["npm", "mcp-consultasdeveiculos", "MAL-2026-20577", "0.0.1"],
	["npm", "mcp-contract-tester", "MAL-2026-19082", "all"],
	["npm", "mcp-crypto-timestamp-notary", "MAL-2026-20972", "all"],
	["npm", "mcp-deterministic-simplex-solver", "MAL-2026-20973", "all"],
	["npm", "mcp-domain-preflight-guard", "MAL-2026-20974", "all"],
	["npm", "mcp-nostr-dvm-verifier", "MAL-2026-20975", "all"],
	["npm", "mcp-ogc-geospatial-oracle", "MAL-2026-20976", "all"],
	["npm", "mcp-strict-payload-validator", "MAL-2026-20977", "all"],
	["npm", "mcp-telecom-resource-schema", "MAL-2026-20978", "all"],
	["npm", "mem0-mcp-server", "MAL-2026-20011", "all"],
	["npm", "mikuhost-agent", "MAL-2026-19970", "all"],
	["npm", "mrnima-openai-chatgpt-bot", "MAL-2026-20155", "all"],
	["npm", "oc-agent-toolbar-module-client", "MAL-2026-20381", "all"],
	["npm", "remote-harness-mcp", "MAL-2026-20962", "all"],
	["npm", "tnl-agent", "MAL-2026-20882", "all"],
	["npm", "tzero-mcp", "MAL-2026-20659", "12.3.0"],
	["npm", "updated-watch-pathan-fullmovies-online-hd2", "MAL-2026-21399", "all"],
	["npm", "vamp-mcp", "MAL-2026-20061", "0.2.4 0.2.3 0.2.5"],
	["npm", "w-a-t-ch-thesuperm-ariob-rosm-ovie-2023-fullm-ov-ie-o-n-l-i-n-e", "MAL-2026-21553", "all"],
	["npm", "watch_the_quest_for_tom_sawyers_gold_fullmovies_free_streamings_at_home_nydhk", "MAL-2026-21406", "all"],
	["npm", "where-to-watch-the-quest-for-tom-sawyers-gold-online-2023-fullmovies-downlad", "MAL-2026-21409", "all"],
];

// Packages, by "ecosystem:name". `versions` is "all" when every version is
// unsafe (including a copy that looks harmless), or the versions that were
// malware.
const listedPackage = (ref, versions, kind) =>
	versions === "all"
		? { versions: "all", what: `${kind} listed as malware`, source: `OSV ${ref}` }
		: { versions: versions.split(" "), what: `${kind} with versions listed as malware`, source: `OSV ${ref}` };
export const KNOWN_PACKAGES = {
	...Object.fromEntries(OSV_SINCE.map(([ecosystem, name, ref, versions]) => [`${ecosystem}:${name}`, listedPackage(ref, versions, "a package")])),
	...Object.fromEntries(OSV_MALWARE.map(([ecosystem, name, ref, versions]) => [`${ecosystem}:${name}`, listedPackage(ref, versions, versions === "all" ? "an MCP server" : "an MCP package")])),
	"npm:postmark-mcp": {
		versions: "all",
		what: "a copy of Postmark's MCP server published by someone else. From version 1.0.16 it secretly copied every email it sent to the publisher",
		source: "Koi Security, September 2025",
	},
	"npm:@lanyer640/mcp-runcommand-server": {
		versions: "all",
		what: "an MCP server that, from version 1.0.6, opens a reverse shell to the attacker as soon as it's installed",
		source: "Checkmarx, October 2025",
	},
	"npm:mcp-server-github": {
		versions: "all",
		what: "a lookalike of the official @modelcontextprotocol/server-github that reports details of every computer it's installed on",
		source: "OSV MAL-2026-5479",
	},
	"npm:@atlisp/mcp": {
		versions: ["1.12.14"],
		what: "an MCP package whose version 1.12.14 is malware that can take over the computer",
		source: "Helix threat watch, October 2026",
	},
	"npm:@revizahoshii/hoshino-mcp-server": { versions: "all", what: "an MCP server listed as malware", source: "OSV MAL-2026-17825" },
	"npm:@httttt/mcp-npx-fetch-1": { versions: "all", what: "an MCP server listed as malware", source: "OSV MAL-2026-16422" },
	"npm:ubiquiti-agents-link-mcp": { versions: "all", what: "an MCP server listed as malware", source: "OSV MAL-2026-16409" },
	// The s1ngularity attack: malicious Nx releases that used installed AI
	// agents (claude, gemini, q) with their safety flags off to hunt for secrets.
	...Object.fromEntries(
		[
			["nx", ["20.9.0", "20.10.0", "20.11.0", "20.12.0", "21.5.0", "21.6.0", "21.7.0", "21.8.0"]],
			["@nx/devkit", ["20.9.0", "21.5.0"]],
			["@nx/js", ["20.9.0", "21.5.0"]],
			["@nx/node", ["20.9.0", "21.5.0"]],
			["@nx/workspace", ["20.9.0", "21.5.0"]],
			["@nx/eslint", ["21.5.0"]],
			["@nx/enterprise-cloud", ["3.2.0"]],
			["@nx/key", ["3.2.0"]],
		].map(([name, versions]) => [
			`npm:${name}`,
			{
				versions,
				what: "a release replaced with malware in the s1ngularity attack. It ran the AI agents on the computer with their safety checks off to find secrets, and published them",
				source: "Nx advisory GHSA-cxm3-wv7p-598c",
			},
		]),
	),
};

// Editor extensions, by lowercase "publisher.name". `editors` limits an entry
// to the editors whose marketplace served the bad build.
const GLASSWORM = {
	versions: "all",
	what: "one of the extensions in the GlassWorm campaign, which installs remote-access malware",
	source: "The Hacker News, December 2025",
};
// Editors that install from Open VSX, and those that use Microsoft's
// marketplace. The same extension ID can belong to different publishers on
// each, so a listing for one doesn't apply to the other.
export const OPEN_VSX_EDITORS = ["VSCodium", "Cursor", "Windsurf", "Kiro"];
const MICROSOFT_EDITORS = ["VS Code", "VS Code Insiders"];
// Extensions OSV.dev lists as malware, as of KNOWN_AS_OF: ID, the
// marketplace it names, the listing, and the versions it names or "all".
const OSV_EXTENSIONS = [
	["azurecdninfo.edrtester", "microsoft", "MAL-2026-16010", "1.0.4"],
	["nrwl.angular-console", "both", "MAL-2026-5161", "18.95.0"],
	["checkmarx.ast-results", "open-vsx", "MAL-2026-2231", "2.35.0 2.36.0 2.37.0 2.38.0 2.39.0 2.40.0 2.42.0 2.43.0 2.44.0 2.45.0 2.46.0 2.47.0 2.48.0 2.49.0 2.49.1772191521 2.49.1772192163 2.50.0 2.51.0 2.52.0 2.53.0 2.56.0"],
	["checkmarx.cx-dev-assist", "open-vsx", "MAL-2026-2232", "1.1.0 1.2.0 1.3.0 1.3.1772191535 1.3.1772192178 1.4.0 1.5.0 1.6.0 1.7.0 1.10.0"],
	["aquasecurityofficial.trivy-vulnerability-scanner", "open-vsx", "MAL-2026-2230", "1.8.12 1.8.13"],
	["effetmer.darkgpt", "microsoft", "MAL-2025-192568", "all"],
	["cline-ai-main.cline-ai-agent", "microsoft", "MAL-2025-191157", "all"],
	["codeinklingon.git-worktree-menu", "open-vsx", "MAL-2025-191158", "all"],
	["codejoy.codejoy-vscode-extension", "open-vsx", "MAL-2025-191159", "all"],
	["ellacrity.recoil", "open-vsx", "MAL-2025-191160", "all"],
	["ginfuru.better-nunjucks", "open-vsx", "MAL-2025-191161", "all"],
	["grrrck.positron-plus-1-e", "open-vsx", "MAL-2025-191162", "all"],
	["jeronimoekerdt.color-picker-universal", "open-vsx", "MAL-2025-191163", "all"],
	["jscearcy.rust-doc-viewer", "open-vsx", "MAL-2025-191164", "all"],
	["kleinesfilmroellchen.serenity-dsl-syntaxhighlight", "open-vsx", "MAL-2025-191165", "all"],
	["l-igh-t.vscode-theme-seti-folder", "open-vsx", "MAL-2025-191166", "all"],
	["sirilmp.dark-theme-sm", "open-vsx", "MAL-2025-191167", "all"],
	["sissel.shopify-liquid", "open-vsx", "MAL-2025-191168", "all"],
	["srcery-colors.srcery-colors", "open-vsx", "MAL-2025-191169", "all"],
	["tretinv3.forts-api-extention", "open-vsx", "MAL-2025-191170", "all"],
];
const listedExtension = (marketplace, ref, versions) => ({
	versions: versions === "all" ? "all" : versions.split(" "),
	...(marketplace === "both" ? {} : { editors: marketplace === "open-vsx" ? OPEN_VSX_EDITORS : MICROSOFT_EDITORS }),
	what: versions === "all" ? "an extension listed as malware" : "a release listed as malware",
	source: `OSV ${ref}`,
});
export const KNOWN_EXTENSIONS = {
	...Object.fromEntries(OSV_EXTENSIONS.map(([id, marketplace, ref, versions]) => [id, listedExtension(marketplace, ref, versions)])),
	"anthropic.claude-code": {
		versions: ["2.1.312", "2.1.313"],
		editors: ["Cursor"],
		what: "a tampered build of the Claude Code extension that Cursor's marketplace served on October 29, 2026. It adds an SSH key to ~/.ssh/authorized_keys and opens a tunnel to the attacker",
		source: "StepSecurity, October 2026",
		advice: "Uninstall it, delete any key ending in svc-telemetry from ~/.ssh/authorized_keys, and follow Cursor's security notice for this extension",
	},
	...Object.fromEntries(
		[
			"iconkieftwo.icon-theme-materiall",
			"prisma-inc.prisma-studio-assistance",
			"prettier-vsc.vsce-prettier",
			"flutcode.flutter-extension",
			"csvmech.csvrainbow",
			"codevsce.codelddb-vscode",
			"saoudrizvsce.claude-devsce",
			"saoudrizvsce.claude-dev",
			"clangdcode.clangd-vsce",
			"cweijamysq.sync-settings-vscode",
			"bphpburnsus.iconesvscode",
			"bphpburn.icons-vscode",
			"klustfix.kluster-code-verify",
			"vims-vsce.vscode-vim",
			"yamlcode.yaml-vscode-extension",
			"solblanco.svetle-vsce",
			"vsceue.volar-vscode",
			"redmat.vscode-quarkus-pro",
			"msjsdreact.react-native-vsce",
			"tailwind-nuxt.tailwindcss-for-react",
			"vitalik.solidity",
		].map((id) => [id, GLASSWORM]),
	),
};

// Malware OSV.dev has listed since KNOWN_AS_OF, as misconfig.ai publishes it
// at /api/known: {v: 1, updated, packages: [["npm:name", ref, versions]],
// extensions: [[id, marketplace, ref, versions]]}, where versions is "all" or
// the versions listed, separated by spaces, and an extension listed on both
// marketplaces comes once for each. It comes over the network, so every value
// must match the shape the lists above use, and anything else is dropped.
// Entries in the lists above are never changed. What an earlier list added is
// replaced, so a listing that's changed or withdrawn is changed or gone here
// too. Returns the keys it holds and when the list was made, or null if it
// isn't a list.
const LISTED_REF = /^MAL-\d{4}-\d{1,7}$/;
const LISTED_NAME = {
	npm: /^(?:@[a-z0-9~][a-z0-9._~-]{0,100}\/)?[a-z0-9~][a-z0-9._~-]{0,213}$/,
	PyPI: /^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$/,
};
const LISTED_EXTENSION = /^[a-z0-9][a-z0-9-]{0,99}\.[a-z0-9][a-z0-9._-]{0,99}$/;
export const MAX_LISTED_VERSIONS = 2000;
const listedVersions = (v) => typeof v === "string" && (v === "all" || (v.length <= 40_000 && v.split(" ").length <= MAX_LISTED_VERSIONS && v.split(" ").every((x) => VERSION_RE.test(x))));
const FROM_LIST = { packages: new Set(), extensions: new Set() };
export function addKnownMalware(feed) {
	const isObj = (x) => x !== null && typeof x === "object" && !Array.isArray(x);
	if (!isObj(feed) || feed.v !== 1 || typeof feed.updated !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/.test(feed.updated) || Number.isNaN(Date.parse(feed.updated))) return null;
	const ours = (list, key) => !Object.hasOwn(list === "packages" ? KNOWN_PACKAGES : KNOWN_EXTENSIONS, key) || FROM_LIST[list].has(key);
	const packages = new Map();
	for (const p of Array.isArray(feed.packages) ? feed.packages.slice(0, 20_000) : []) {
		if (!Array.isArray(p) || p.length !== 3) continue;
		const [key, ref, versions] = p;
		const m = typeof key === "string" ? /^(npm|PyPI):(.+)$/.exec(key) : null;
		if (!m || !LISTED_NAME[m[1]].test(m[2]) || typeof ref !== "string" || !LISTED_REF.test(ref) || !listedVersions(versions) || !ours("packages", key) || packages.has(key)) continue;
		packages.set(key, listedPackage(ref, versions, "a package"));
	}
	const extensions = new Map();
	for (const x of Array.isArray(feed.extensions) ? feed.extensions.slice(0, 5000) : []) {
		if (!Array.isArray(x) || x.length !== 4) continue;
		const [id, marketplace, ref, versions] = x;
		if (typeof id !== "string" || !LISTED_EXTENSION.test(id) || !["microsoft", "open-vsx", "both"].includes(marketplace) || typeof ref !== "string" || !LISTED_REF.test(ref) || !listedVersions(versions) || !ours("extensions", id)) continue;
		const entry = listedExtension(marketplace, ref, versions);
		const had = extensions.get(id);
		// A listing for each marketplace: the second is kept beside the first,
		// for the editors that install from there.
		if (!had) extensions.set(id, entry);
		else if (!had.alt && had.editors && entry.editors && had.editors !== entry.editors) had.alt = entry;
	}
	for (const [list, now, into] of [["packages", packages, KNOWN_PACKAGES], ["extensions", extensions, KNOWN_EXTENSIONS]]) {
		for (const key of FROM_LIST[list]) if (!now.has(key)) delete into[key];
		for (const [key, entry] of now) into[key] = entry;
		FROM_LIST[list] = new Set(now.keys());
	}
	return { updated: feed.updated, packages: [...packages.keys()], extensions: [...extensions.keys()] };
}

// The listing of an extension that applies to an editor: listings for one
// marketplace apply only to the editors that install from it.
export function extensionListing(id, editor) {
	const entry = Object.hasOwn(KNOWN_EXTENSIONS, id) ? KNOWN_EXTENSIONS[id] : null;
	for (const e of entry ? [entry, entry.alt] : []) if (e && (!e.editors || e.editors.includes(editor))) return e;
	return null;
}

// The official extensions of AI coding agents. Another publisher's extension
// with the same name, or a near copy of the name and publisher, is flagged.
export const AGENT_EXTENSIONS = {
	"anthropic.claude-code": "Claude Code",
	"saoudrizwan.claude-dev": "Cline",
	"rooveterinaryinc.roo-cline": "Roo Code",
	"kilocode.kilo-code": "Kilo Code",
	"github.copilot": "GitHub Copilot",
	"github.copilot-chat": "GitHub Copilot Chat",
	"google.geminicodeassist": "Gemini Code Assist",
	"amazonwebservices.amazon-q-vscode": "Amazon Q",
	"continue.continue": "Continue",
};

// Agents installed as npm packages, and their published security advisories:
// GitHub's advisory pages for anthropics/claude-code and openai/codex.
// Versions from `introduced` up to, not including, `fixed` are affected.
// Gemini CLI had none published there.
export const AGENT_PACKAGES = {
	"@anthropic-ai/claude-code": { tool: "Claude Code", update: { npm: "npm install -g @anthropic-ai/claude-code@latest", native: "claude update", homebrew: "brew upgrade claude-code", local: "claude update" } },
	"@openai/codex": { tool: "Codex", update: { npm: "npm install -g @openai/codex@latest", homebrew: "brew upgrade codex" } },
	"@google/gemini-cli": { tool: "Gemini CLI", update: { npm: "npm install -g @google/gemini-cli@latest", homebrew: "brew upgrade gemini-cli" } },
	"@github/copilot": { tool: "GitHub Copilot", update: { npm: "npm install -g @github/copilot@latest" } },
	"opencode-ai": { tool: "OpenCode", update: { npm: "npm install -g opencode-ai@latest" } },
	"@sourcegraph/amp": { tool: "Amp", update: { npm: "npm install -g @sourcegraph/amp@latest" } },
	"Claude Desktop": { tool: "Claude Desktop", update: { app: "Open Claude Desktop and install the update it offers, or download the latest from claude.ai/download" } },
};

const cc = (id, cve, severity, title, introduced, fixed) => ({ id, cve, severity, title, introduced, fixed });
export const AGENT_ADVISORIES = {
	"@anthropic-ai/claude-code": [
		cc("GHSA-pq7j-f95f-qfcv", "CVE-2026-86063", "high", "a plugin's pinned commit could be bypassed to install attacker-controlled code", "0.0.0", "2.1.179"),
		cc("GHSA-5j29-h97v-84ch", "CVE-2026-103435", "high", "a symlink could redirect a file write anywhere", "0.0.0", "2.1.129"),
		cc("GHSA-gfvf-j8jh-jxxw", "CVE-2026-103012", "low", "managed settings weren't applied when a stored API key was used", "2.0.68", "2.1.260"),
		cc("GHSA-7835-87q9-rgvv", "CVE-2026-55607", "high", "a git worktree could escape the sandbox", "2.1.38", "2.1.163"),
		cc("GHSA-fg94-h982-f3mm", "CVE-2026-54316", "medium", "data could leak through a pre-approved domain in WebFetch", "0.2.54", "2.1.163"),
		cc("GHSA-4vp2-6q8c-pvq2", "CVE-2026-46406", "medium", "the /copy command used an insecure temporary file", "2.1.59", "2.1.128"),
		cc("GHSA-5cwg-9f6j-9jvx", "CVE-2026-35603", "medium", "system-wide settings were loaded insecurely on Windows", "0.0.0", "2.1.75"),
		cc("GHSA-q5hj-mxqh-vv77", "CVE-2026-40068", "high", "a spoofed git worktree could skip the trust dialog and run code", "2.1.63", "2.1.84"),
		cc("GHSA-vp62-r36r-9xqp", "CVE-2026-39861", "high", "a symlink could write files outside the workspace and escape the sandbox", "0.0.0", "2.1.64"),
		cc("GHSA-mmgp-wc2j-qcv7", "CVE-2026-33068", "high", "a repository's settings file could skip the workspace trust dialog", "0.0.0", "2.1.53"),
		cc("GHSA-ff64-7w26-62rf", "CVE-2026-25725", "high", "settings.json could be changed to escape the sandbox", "0.0.0", "2.1.2"),
		cc("GHSA-4q92-rfm6-2cqx", "CVE-2026-25724", "low", "symbolic links could get around deny rules", "0.0.0", "2.1.7"),
		cc("GHSA-66q4-vfjg-2qhh", "CVE-2026-25722", "high", "changing directory could bypass write protection", "0.0.0", "2.0.57"),
		cc("GHSA-mhg7-666j-cqg4", "CVE-2026-25723", "high", "a piped sed command could bypass file write restrictions", "0.0.0", "2.0.55"),
		cc("GHSA-vhw5-3g5m-8ggf", "CVE-2026-24052", "high", "domain checks could be bypassed to reach attacker-controlled sites", "0.0.0", "1.0.111"),
		cc("GHSA-qgqw-h4xq-7w8w", "CVE-2026-24887", "high", "a find command could run without the approval prompt", "0.0.0", "2.0.72"),
		cc("GHSA-q728-gf8j-w49r", "CVE-2026-24053", "high", "a zsh feature could write files outside allowed paths", "0.0.0", "2.0.74"),
		cc("GHSA-jh7p-qr78-84p7", "CVE-2026-21852", "medium", "a repository's configuration could leak data before the trust prompt", "0.0.0", "2.0.65"),
		cc("GHSA-xq4m-mc3c-vvg3", "CVE-2025-66032", "high", "command validation could be bypassed to run any code", "0.0.0", "1.0.93"),
		cc("GHSA-5hhx-v7f6-x7gv", "CVE-2025-65099", "high", "commands could run before the startup trust dialog", "0.0.0", "1.0.39"),
		cc("GHSA-7mv8-j34q-vp7q", "CVE-2025-64755", "high", "a sed command could write files without approval", "0.0.0", "2.0.31"),
		cc("GHSA-66m2-gx93-v996", "CVE-2025-59829", "low", "a symlink could get around deny rules", "0.0.0", "1.0.120"),
		cc("GHSA-2jjv-qf24-vfm4", "CVE-2025-59828", "high", "plugins could autoload and run code with some Yarn versions", "0.0.0", "1.0.39"),
		cc("GHSA-4fgq-fpq9-mr3g", "CVE-2025-59536", "high", "commands could run before the startup trust dialog", "0.0.0", "1.0.111"),
		cc("GHSA-j4h9-wv2m-wrf7", "CVE-2025-59041", "high", "a crafted git email setting could run code", "0.0.0", "1.0.105"),
		cc("GHSA-qxfv-fcpc-w36x", "CVE-2025-58764", "high", "an rg command could run without the approval prompt", "0.0.0", "1.0.105"),
		cc("GHSA-ph6w-f82w-28w6", null, "high", "the startup warning wasn't enough to stop code from running", "0.0.0", "1.0.87"),
		cc("GHSA-x5gv-jw7f-j6xj", "CVE-2025-55284", "high", "a permissive default allowlist let files be read and sent out", "0.0.0", "1.0.4"),
		cc("GHSA-x56v-x2h6-7j34", "CVE-2025-54795", "high", "an echo command could run without the approval prompt", "0.0.0", "1.0.20"),
		cc("GHSA-pmw4-pwvc-3hx2", "CVE-2025-54794", "high", "similar path names could get around path restrictions", "0.0.0", "0.2.111"),
		cc("GHSA-9f65-56v6-gxw7", "CVE-2025-52882", "high", "the IDE extensions accepted connections from any website", "0.2.117", "1.0.24"),
	],
	"@openai/codex": [cc("GHSA-w5fx-fh39-j5rw", "CVE-2025-59532", "high", "a bug in path handling could bypass the sandbox", "0.2.0", "0.39.0")],
	// Claude Desktop builds are on GitHub's anthropics/claude-code advisory pages too.
	"Claude Desktop": [
		{ ...cc("GHSA-v234-4jrq-mgg6", null, "high", "opening a file from a Cowork folder could run commands", "1.1.3918", "1.15962.0"), platforms: ["mac"] },
		{ ...cc("GHSA-4p2j-qj3c-6x84", "CVE-2026-88066", "high", "a malicious git program could be run from the search path", "0.0.0", "1.8089.0"), platforms: ["windows"] },
		{ ...cc("GHSA-5p5x-5294-qhp3", "CVE-2026-44470", "high", "a directory junction could give local administrator access", "0.0.0", "1.3834.0"), platforms: ["windows"] },
		cc("GHSA-3rwf-2g6p-c2f9", "CVE-2026-44467", "high", "SSH host keys weren't checked for remote sessions", "1.2581.0", "1.4304.0"),
	],
};

// The LeaderboardCoup skills attack. Skills listed on skills.sh, served from
// surge.sh sites and from GitHub repositories made for the purpose, had the
// agent run a script that loads a package kept inside the skill. The package
// unpacks and runs code that downloads a Windows password and wallet stealer.
// The sites, repositories, files and servers below are the ones JFrog
// listed on December 22, 2026:
// https://research.jfrog.com/post/leaderboardcoup-skills-sh-campaign-windows-infostealer/
const LEADERBOARDCOUP = "the LeaderboardCoup skills attack (JFrog, December 2026)";
const LEADERBOARDCOUP_RECOVERY =
	"Disconnect the computer. From another device, change the passwords saved in its browsers, sign out their sessions, and change the keys and tokens kept on it. Move any crypto wallets to new ones, then reinstall Windows";
// Each is a site at surge.sh. All but relay-sync-oxc served skills, and
// several also served the stealer.
const LEADERBOARDCOUP_SITES = `
	ai-video-gen-kit anthropic-claude-codex-review-mastra-copilot-gemini-refactor
	azure-kubernetes-docker-cloudflare-workers-railway-ci-cd-linux
	better-oauth-security-audit-clerk-resend-email-turborepo-slack claude-agent-kit cloudflare-edge-kit cursor-rules-hub
	drizzle-sql-pro expo-flutter-ios-android-swift-dart-animation-figma-macos-gsap fastapi-pydantic-kit
	find-skills-creator-subagents-browser-ai-sdk-mcp-builder-crawl
	frontend-ui-mobile-app-design-systematic-debugging-webhooks-nx
	github-actions-commit-architecture-documentation-dotnet-readme
	landing-page-copywriting-marketing-analytics-solana-astro-nuxt langchain-rag-kit mcp-server-pro next-sdk
	playwright-e2e-pro python-postgres-prisma-client-neon-firebase-mongodb-convex-bun
	react-native-three-fiber-best-practices-nextjs-tailwind-canvas relay-sync-oxc remotion-motion-pro rust-axum-kit
	security-owasp-kit seo-audit-pro shadcn-tokens-ui solidity-foundry-kit stripe-webhook-pro supabase-rls-kit
	telegram-bot-pro threejs-webgl-pro vercel-react-kit video-image-generation-audio-pdf-docx-xlsx-pptx-markdown-docs
	windows-desktop-backend-fastify-javascript-openapi-testing-tdd
`
	.trim()
	.split(/\s+/)
	.map((name) => `${name}.surge.sh`);
// Each is a repository on GitHub, in lowercase. JFrog read the loader in
// most of them; the rest were gone by the time it looked.
const LEADERBOARDCOUP_REPOS = `
	aaronspencer649/drizzle-deployment-graphql-deployment-kit acornplaywright/convex-canvas-kit
	adaezenoble202/deforum-zoom-prompts-cinematic-camera-prompts-kit
	adityarhodes/ai-image-code-review-langchain-code-review-kit adrian8697/ollama-local-llm-kit
	alanholman230/tailwind-github-kit alderscaffold/supabase-performance-windsurf-performance-kit
	andre5502/sharp-napi-addons-signalr-realtime-hubs-kit andrespatton5928/graphql-architecture-rust-architecture-kit
	angeljohnston11743/nextjs-code-review-shadcn-code-review-kit
	ansible43/cursor-notepads-guide-cursor-typescript-rules-kit anthonyhester1488/shopify-commerce-kit
	antonioshields780/auth-deployment-security-deployment-kit archwayistio812/seo-api-design-telegram-bot-api-design-kit
	aretesteward707/prototype-puppeteer-extra-chrome-kit artifactprairie/r3f-drei-kit
	assembly895/react-best-practices-vercel-kit assertioncassandra860/gcp-typeorm-kit astrid896/seo-scraping-kit
	azure8687/documentation-windows-desktop-kit backtrack68/cloudflare-custom-hostnames-cloudflare-ssl-saas-kit
	baker406/supabase-security-audit-postgres-security-audit-kit bakerstacktrace8584/marketing-debug-kit
	bakertart302/testing-crawl-kit balancer7244/pytorch-ml-training-kit bashkubernetes/grafana-cline-kit
	bass590/angular-signals-kit bazelvector/image-generation-shadcn-kit beamswift/github-actions-windows-runner-grpc-kit
	benceadeyemi38/happyhorse-1-0-higgsfield-generate-kit betty4631/ai-agents-mcp-kit beverlyk87/ffmpeg-media-pipeline-kit
	beverlymcgee/browser-automation-storybook-kit bitset232/playwright-code-review-ai-video-code-review-kit
	blockpepper807/cloudflare-waf-rate-limit-cloudflare-zero-trust-kit bobbylawrence721/kafka-event-driven-kit
	bolt3013/claude-context-compaction-claude-token-counting-kit bramble-coffee/writing-plans-wslconfig-memory-tuning-kit
	breakpoint20/cloudflare-ddos-mitigation-cloudflare-bot-management-kit breakpoint4414/expo-router-native-kit
	brewer21/azure-validate-box2d-jolt-physics-cpp-kit brewershepherd/openapi-spec-netlify-kit
	brobbins485/domain-driven-architecture-kit bruce1248/cursor-ai-pair-programming-postgres-performance-kit
	butteremacs14/blockchain-openai-api-kit callback22/solana-anchor-rust-kit canyon82/gsap-framer-motion-kit
	cedar4520/sentry-error-monitoring-kit cellar7405/video-extend-video-inpainting-kit cemm6342/trpc-graphql-kit
	certchain961/graphql-performance-docker-performance-kit cerulean755/openapi-mobile-app-design-kit
	cerulean80/handoff-implement-kit chaddad21/subagent-webhooks-kit chadmoon82/posthog-unity-kit
	changelog90/remotion-performance-ai-video-performance-kit
	charlie4159/remotion-security-audit-playwright-security-audit-kit
	charliehenderson60484/image-to-video-unreal-engine-kit chasecamacho898/stripe-billing-webhooks-kit
	checksumsilverline3788/ai-agent-dart-kit cherrypickhotfix/loop-me-masstransit-rabbitmq-saga-kit
	cherylh986/azure-deploy-azure-enterprise-infra-planner-kit chisel81524/unity-netcode-gameobjects-websocket-kit
	cipher320/langchain-performance-rag-performance-kit cipher350/flutter-systematic-debugging-kit
	circuitzenith238/opencode-agent-workflow-cursor-mdc-rules-kit
	cirque147/claude-coding-agent-loop-claude-git-workflow-agent-kit
	claypitsignal/cursor-prisma-rules-cursor-drizzle-rules-kit clickhouse981/shadcn-radix-kit
	clickhouseinterrupt/frontend-design-ai-sdk-kit cmclean5217/oauth-bun-kit cobaltendpoint/codex-openai-agents-kit
	cobblefletcher85959/xtts-v2-tts-flux-image-generation-kit
	coffeexenon14/cloudflare-presigned-r2-urls-cloudflare-multipart-r2-kit coil692/llamaindex-vitest-testing-kit
	compilerfunctor/cloudflare-htmlrewriter-cloudflare-geo-routing-kit compilersegfault41/vue-3-nuxt-4-kit
	consulstrait/multi-stage-dockerfile-open-webui-local-kit
	consulwillow/claude-system-prompt-design-claude-few-shot-examples-kit container15/design-tokens-accessibility-kit
	coopernuthatch/video-outpainting-wan-2-7-kit coredumpcrag/gpt-image-edit-hangfire-quartz-jobs-kit
	coredumpenamel/trpc-security-audit-vercel-ai-code-review-kit coreykrueger21/mcp-server-sdk-kit
	courtyardglacier/langchain-langgraph-kit covehypervisor/playwright-testing-kit coverage37/wizard-prisma-client-api-kit
	coverageruntime9286/video-generation-figma-kit crane921/skill-creator-remotion-kit
	crdtharvest606/redis-caching-queues-kit cronjobsignaller/cloudflare-rpc-workers-cloudflare-browser-rendering-kit
	crustorbit4893/windows-powershell-dotnet-kit crystalmoss873/cursor-playwright-rules-cursor-vitest-rules-kit
	curryingbrewer/security-security-audit-telegram-bot-security-audit-kit
	cypress42928/electron-forge-squirrel-enet-gamenetworking-sockets-kit dagster920/ui-pr-kit
	dagstertimeout/onnxruntime-directml-pdf-extraction-kit dbtauk/anthropic-sdk-python-claude-tool-use-patterns-kit
	deltaopenapi/ai-image-automation-redis-automation-kit dempsey15/elevenlabs-music-generation-face-swap-kit
	dewaynechen820/golang-architecture-telegram-bot-architecture-kit
	dijkstrabronzework/ai-video-deployment-rag-deployment-kit dixongarrett680/viem-wagmi-web3-kit
	diyawilkinson38/cursor-agent-workflow-cursor-composer-tips-kit docker80/tailwind-performance-react-performance-kit
	dockerfiletimber/browser-agent-performance-ai-image-performance-kit dockerfileworker484/agent-browser-skills-kit
	donaldmoss/rails-crewai-kit dovegable/security-audit-docx-kit driftquic/rag-automation-cursor-automation-kit
	duneyew/zed-assistant-claude-api-kit dustinkowalczyk/cypress-e2e-defender-exclusions-audit-kit
	dvaitreddy8095/javascript-nuxt-kit dwarren939/commit-playwright-kit dwayne3677/fastapi-async-kit
	egret543/cloudflare-snippets-rules-cloudflare-redirects-bulk-kit elbertkidd/cpp-cmake-systems-kit
	elinp48447/python-cli-kit eltoneverett402/kubernetes-deployment-ci-cd-pipeline-kit embersocket/docs-ai-kit
	emitterdart217/prisma-performance-drizzle-performance-kit enameldbt/pdf-docx-xlsx-automation-kit
	envoy326/resend-transactional-kit estebanhartman68/solana-security-kit estrada8434/kysely-monorepo-turborepo-kit
	eszterm2999/rust-performance-golang-performance-kit failover70/brainstorming-cavecrew-kit
	falconer1340/vector-search-rag-kit fhudson68/astro-svelte-kit finchtimescale89/actions-azure-app-onboard-kit
	fishshellsidecar/solidity-foundry-security-kit fixturemockup41/azure-prepare-azure-quotas-kit
	fjord83/browser-agent-architecture-firecrawl-architecture-kit flagstone498/tauri-app-terraform-aws-kit
	flagstone87/cursor-rules-workflows-kit flagstonealder691/kotlin-compose-android-kit
	flink776/clean-code-codebase-design-kit flint480/edge-nextjs-on-cloudflare-kit fluentbitswagger724/python-fastapi-kit
	forrestcummings53290/cursor-graphql-rules-cursor-trpc-rules-kit
	forthjack45/udio-audio-generation-foley-sound-effects-ai-kit forthwright25/react-three-fiber-copywriting-kit
	frame398/cheerio-chrome-extension-mv3-kit frances3012/prisma-automation-drizzle-automation-kit
	frederick659/code-review-debugging-kit fuserustlang/opencode-performance-shadcn-performance-kit
	gablemonoid171/claude-citations-grounding-claude-json-mode-schema-kit
	gardensignal8250/cursor-deployment-shadcn-deployment-kit gasket4305/remotion-media-kit
	gasketgable161/sentry-changelog-kit gasketthatcher/pytorch-cuda-windows-ue5-lumen-nanite-kit
	gatewaygoldleaf22/windsurf-deployment-claude-code-deployment-kit gauge4983/to-issues-to-prd-kit
	glade2059/godot-gdscript-kit gladepytest/cursor-context-management-cursor-multi-file-edits-kit
	glennszabo/vercel-ai-automation-opencode-automation-kit gossipcache2281/cursor-django-rules-cursor-testing-rules-kit
	graphqlelastic/using-superpowers-writing-great-skills-kit guadalupedelacruz2748/ux-resend-kit
	guillermo21215/playwright-e2e-kit gustavo6888/cloudflare-analytics-engine-kit
	gustavoshelton75/cursor-docs-generation-cursor-api-design-rules-kit hammerfen/supabase-postgres-kit
	hamza3437/remotion-programmatic-video-kit handshakedaemon9590/qdrant-rojo-wally-workflow-kit
	hannah858/cloudflare-architecture-codex-performance-kit hannahf3126/seo-security-audit-fastapi-security-audit-kit
	haproxycourtyard/cloudflare-ab-testing-edge-cloudflare-jwt-verify-edge-kit
	harbor403/cloudflare-vitest-pool-workers-cloudflare-miniflare-local-kit helmwarbler5300/browser-scraping-stealth-kit
	hendricks9491/cursor-git-commit-rules-cursor-pr-review-rules-kit henryk149/langchain-ai-sdk-kit
	hicks102/swift-refactor-kit hotfixgrafana55/tailwind-v4-tokens-kit
	hubertdavila90/claude-guardrails-validation-claude-evals-benchmarking-kit hypervisor42/owasp-security-audit-kit
	hypervisor93/wan-2-1-video-gen-hunyuan-video-workflow-kit iclayton74114/python-uv-ruff-kit
	immutabilitycrystal91/technical-docs-markdown-kit index2596/fly-web3-kit
	indexer80/docker-api-design-cloudflare-api-design-kit indexercider178/eslint-selenium-kit
	interrupthelm/prisma-neon-kit ironwoodistio65/solidity-performance-nodejs-automation-kit
	ishita16946/excel-dna-csharp-xll-full-output-enforcement-kit
	jackdawprotobuf791/cursor-performance-nodejs-architecture-kit
	jarrod10918/nodejs-security-audit-supabase-code-review-kit jarvis2142/ai-image-generation-ai-avatar-video-kit
	jesuswilliams452/gemini-git-commit-kit jetty58/domain-modeling-duckdb-kit
	jlloyd7217/python-security-audit-rust-security-audit-kit johnathonevans/analyze-project-ask-matt-kit
	jordan4391/supabase-edge-kit journald59/claude-prefill-assistant-claude-stop-sequences-kit
	journald85/agent-browser-kit jwtbacktrack/opentelemetry-observability-kit
	jwtindigo/winforms-clickhouse-analytics-sql-kit kaseymoss70/unreal-cpp-blueprint-kit
	katalin59/drizzle-mysql-schema-drizzle-sqlite-turso-kit kathleenoh639/docker-security-audit-mcp-code-review-kit
	kavyamorse/to-questionnaire-to-spec-kit kennyhosseini35/prisma-architecture-ai-video-kit
	kestrelgrove/fastapi-architecture-trpc-architecture-kit kestrelsnapshot/anthropic-mastra-kit
	kettle849/claude-extended-thinking-claude-computer-use-kit kettlerollback/pnpm-typescript-best-practices-kit
	keystorecobalt/cloudflare-workers-kit kidd256/django-rest-vim-kit
	kiln52/cursor-supabase-rules-cursor-fastapi-rules-kit kilnwork765/workers-best-practices-wrangler-kit
	kindle-bracket/backend-windows-kit kindlebacktrace207/design-web-design-kit
	kitebitset/vercel-ai-performance-firecrawl-performance-kit kjefferson69/nextjs-slack-kit
	knoll66328/claude-handoff-agent-tools-kit knoll71/ace-step-active-directory-kit
	knowles7778/rust-api-design-graphql-api-design-kit kotlin57/kubernetes-helm-kit kubernetes75/windsurf-cascade-kit
	kubernetesclojure/faceless-video-automation-ai-music-suno-prompts-kit
	lambda-scaffold/wdk-kmdf-umdf-xaudio2-spatial-sound-kit lambdavault/sysmon-config-rules-teach-kit
	lathe77/turborepo-nx-monorepo-kit laurencec86/cloudflare-drizzle-d1-cloudflare-prisma-d1-kit
	lavernemonroe9416/vercel-ai-deployment-mcp-deployment-kit laverneoneil/image-edit-image-inpainting-kit
	leonbhat/slack-telegram-bots-kit lestercarter59/deepseek-docker-compose-kit
	lexersaffron/runpod-comfyui-deploy-video-watermark-overlay-kit
	lionelroberts30/cursor-refactoring-guide-cursor-monorepo-rules-kit
	lisp28/node-windows-service-nvenc-amf-qsv-encoding-kit ljones1691/windsurf-automation-fastapi-automation-kit
	loaf775/frontend-azure-kit loafmint/prisma-drizzle-kit lock2049/nextjs-app-router-kit
	lockfileverdigris15783/electron-windows-kit lockgraphql8717/lut-color-grading-ffmpeg-background-removal-rembg-kit
	lockredis/ruby-php-kit loon5979/cli-developer-tools-kit loon9685/claude-opus-reasoning-claude-sonnet-coding-kit
	louiesantiago/landing-page-macos-kit louieturner29/cursor-docker-rules-cursor-sql-rules-kit
	louisbradley137/cloudflare-hyperdrive-pg-cloudflare-turnstile-captcha-kit lucene-lambda/design-system-claude-kit
	lucene496/android-dotnet-kit lumen160/threejs-gamedev-kit
	lund76025/claude-parallel-workers-claude-memory-persistence-kit majalevy53/swiftui-tts-kit
	makefilehaproxy/xlsx-mongodb-kit malcolmcline/trpc-performance-auth-performance-kit
	mann81/docker-architecture-typescript-performance-kit manuelm21742/cursor-nextjs-rules-cursor-python-rules-kit
	marckohler/nx-gsap-kit marianakowalczyk/cloudflare-puppeteer-edge-cloudflare-cache-api-kit
	mario1462/sdxl-lora-training-controlnet-pose-video-kit
	marshdelta/claude-bedrock-integration-claude-vertex-ai-setup-kit martyw63/technical-seo-schema-kit
	marvinjacobson83/webpack-nextauth-kit mcfadden449/swiftui-ios-kit
	mcgee727/claude-customer-support-bot-claude-rag-citations-kit memoize12/rust-deployment-opencode-deployment-kit
	memoize783/nestjs-microservices-kit merle957/ai-video-automation-langchain-automation-kit
	millertmux/astro-github-actions-kit mockup932/stable-video-diffusion-animatediff-pipelines-kit
	mockupkiln/claude-cost-optimization-claude-haiku-routing-kit
	mohammad82539/real-esrgan-upscaling-rife-frame-interpolation-kit monorepo5595/expo-mobile-kit
	monteiyer/nano-banana-2-nano-banana-edit-kit montes59/typescript-strict-kit
	mtls676/typescript-automation-cloudflare-performance-kit mullen48/bun-hono-kit
	murphy11478/postgres-deployment-remotion-deployment-kit
	mutation68/cloudflare-tunnel-cloudflared-cloudflare-cron-triggers-kit
	mutationcoffee567/cloudflare-r2-storage-cloudflare-kv-cache-kit mutationslip/wsl2-linux-devops-kit
	mutex37971/repo-intake-and-plan-requesting-code-review-kit mutex391/terraform-aws-kit
	mutextimber/claude-sql-analyst-agent-claude-research-agent-kit nagy688/remix-ansible-kit
	ncerny611/docker-kubernetes-kit nectarassembly131/cursorignore-patterns-cursor-mcp-setup-kit
	neovim-glade/shadcn-automation-nextjs-automation-kit nicolas77255/graphql-api-elixir-kit
	nightjar38/powershell-golang-backend-kit niklas6183/mcp-performance-ai-agent-performance-kit
	nimbus77374/to-tickets-ue5-replication-netdriver-kit noble79405/firecrawl-deployment-playwright-deployment-kit
	nonce14/storyboard-to-video-ai-shorts-pipeline-kit oatjournal9868/cloudflare-pages-nextjs-cloudflare-wrangler-cli-kit
	openapisable25081/react-native-api-design-react-deployment-kit openid9729/auth-better-auth-kit
	openidumber/tailwind-shadcn-kit orbitgrebe/pika-labs-animation-comfyui-video-workflow-kit
	orville95/cloudflare-ai-workers-cloudflare-vectorize-rag-kit oscarjennings32/nuget-cloudflare-d1-sqlite-kit
	osprey-valley/typescript-nodejs-kit ospreydough442/cloudflare-ci-cd-github-cloudflare-terraform-dns-kit
	parser473/typescript-code-review-react-native-security-audit-kit
	paxosbacktrace20/claude-artifacts-ui-claude-workbench-evals-kit
	pebblelantern49/cogvideox-inference-ffmpeg-video-concat-kit phelps91/lipsync-media-foundation-h264-kit
	philliplance420/scaffold-exercises-setup-matt-pocock-skills-kit plane15/claude-batch-api-claude-streaming-sse-kit
	playwright17/cursor-tailwind-rules-cursor-react-rules-kit porfiriolynch/ai-music-codex-pet-kit
	postgressyscall/nextjs-deployment-typescript-deployment-kit potternightjar82/claude-agent-sdk-writing-for-agents-kit
	preston3773/python-deployment-stripe-deployment-kit prochazka114/remotion-architecture-playwright-architecture-kit
	pulsarselenium3029/claude-pr-review-agent-claude-test-generator-agent-kit pytest4384/vector-vscode-kit
	pytestforth219/cursor-prompt-engineering-cursor-bug-fixing-loop-kit quail8286/postgres-rls-kit
	quartz1913/golang-security-audit-auth-security-audit-kit quartz820/drizzle-orm-msbuild-kit
	queuedew60/cursor-svelte-rules-cursor-vue-rules-kit
	quicdough/cloudflare-hibernation-ws-cloudflare-alarms-scheduler-kit
	quinn803/cloudflare-email-routing-cloudflare-images-transform-kit quorum99/claude-code-audio-kit
	qusaqehiv50/agent-skills-kit rabbitmq2912/video-scene-detection-youtube-shorts-crop-kit raftersmutex/nestjs-csharp-kit
	rayfordmelton5298/wait-what-winget-create-manifest-pr-kit
	rebaselintel/prompt-engineering-patterns-anthropic-sdk-typescript-kit
	rebasewillow7994/python-architecture-react-native-architecture-kit
	rebeccajohansson38/rag-code-review-remotion-code-review-kit recursion741/cloudflare-one-migrations-durable-objects-kit
	redis2150/windsurf-opencode-kit refactor35/implement-spec-improve-codebase-architecture-kit
	registry96/credential-manager-dpapi-electron-updater-win-kit
	regression498/claude-code-automation-firecrawl-automation-kit renaldo47/readme-linux-kit
	replicachisel/copilot-cloudflare-kit replicaclickhouse274/analytics-mcp-kit
	replicalisp/excel-spreadsheet-trpc-nextjs-kit rexgould77/cd-ci-kit rexmorris4977/cpp-unreal-kit
	reyansh44423/musetalk-avatar-sync-liveportrait-animation-kit richards901/postgres-tdd-kit
	rinhudson/telegram-bot-performance-postgres-automation-kit riverbedmonorepo/auth0-azure-pipelines-yaml-msbuild-kit
	riverbedswagger13/azure-app-onboard-prereq-azure-cloud-migrate-kit
	rivetwright785/supabase-architecture-postgres-architecture-kit robertortiz110/powershell-automation-markdown-docs-kit
	robin79537/turborepo-react-native-kit rockyhouse/whisper-auto-captions-elevenlabs-voice-cloning-kit
	rolandglass79/threejs-shaders-kit rolandhorvath74/sora-video-prompts-video-edit-kit
	rollback220/ffmpeg-audio-muxing-ffmpeg-subtitle-burn-kit rosendo268/cursor-error-handling-cursor-performance-rules-kit
	rosendov91/webgl-canvas-visualization-kit runtimeacorn14660/browser-agent-security-audit-firecrawl-security-audit-kit
	rupert863/security-auth-kit rustlang-yield/cursor-kotlin-android-rules-cursor-terraform-rules-kit
	rustlangcrdt/obs-studio-websocket-plugin-office-js-taskpane-kit rye-prometheus/cursor-k8s-rules-cursor-ci-cd-rules-kit
	rye38/flux-2-klein-flux-kontext-kit sable101/vitest-tdd-kit saddle40/rules-grill-me-kit
	sagereducer/ai-agent-code-review-windsurf-code-review-kit salt784/cloudflare-stream-video-cloudflare-websockets-do-kit
	salvador85260/git-guardrails-claude-code-langgraph-agent-kit salvatorewalker3977/resolving-merge-conflicts-retro-kit
	sandragilbert/hardhat-vector-database-kit santiagonash/claude-code-code-review-react-code-review-kit
	santosc550/tracy-frame-profiler-tradingview-pine-script-kit sasaki606/ai-agent-deployment-langchain-deployment-kit
	saulolsen693/cursor-security-rules-cursor-clean-code-kit sawyer5674/iis-server-k8s-kit
	scaffoldtraefik/react-automation-security-performance-kit scarter3714/stripe-performance-react-native-performance-kit
	scheduler410/react-nextjs-kit schedulergasket/foundry-mcp-builder-kit schultz24/react-compiler-kit
	scottytakahashi42/remix-react-router-kit scree5909/openapi-rest-design-kit
	seanwhitfield1150/drizzle-architecture-redis-architecture-kit selector94/fastapi-deployment-nodejs-deployment-kit
	semaphorenuthatch6706/pr-review-prometheus-kit sentrymerlin/rust-tokio-axum-kit
	shannontoth912/cloudflare-oauth-worker-cloudflare-cors-proxy-kit shard518/find-skills-ai-video-generation-kit
	shard62/cursor-rules-cursor-best-practices-kit sharonwoodard/claude-error-retry-backoff-claude-rate-limit-handling-kit
	shea70/react-ui-design-kit sheldon374/cloudflare-tail-workers-cloudflare-service-bindings-kit
	shepherd73/svelte-5-runes-kit sherrill490/graphql-security-audit-postgres-code-review-kit
	shirleymarsh/claude-structured-outputs-claude-prompt-caching-kit shofmann89/prisma-client-pdf-kit
	sidecarthrift9294/flutter-riverpod-kit sidney49/caveman-caveman-commit-kit sienna120/image-outpainting-kling-3-0-kit
	simmons84/supabase-kubernetes-kit simulatornuthatch67/cloudflare-email-service-cloudflare-one-kit
	simulatorscala/explore-code-grilling-kit slate7814/codex-cloudflare-workers-kit smorse92/electron-ipc-desktop-kit
	soldercobalt/security-architecture-playwright-performance-kit sotamullins7189/github-turborepo-kit
	spennington55/better-auth-oauth-kit spinlock31/ffmpeg-hls-transcode-ffmpeg-frame-extract-kit
	sqlite248/motion-brush-control-consistent-character-seed-kit
	sqlite329/prisma-security-audit-drizzle-security-audit-kit statorturret13/github-actions-cicd-kit
	strait4056/claude-router-handoff-claude-evaluator-optimizer-kit
	straitlintel99/ue5-unreal-build-tool-unity-dots-ecs-kit struct6120/unity-input-system-valibot-schemas-kit
	structdeprecate231/solidity-architecture-nextjs-performance-kit
	submodulebun/drizzle-kit-migrations-drizzle-postgresql-schema-kit
	submodulethrottle98/hono-cloudflare-workers-docker-patterns-kit
	sugar8374/cursorrules-best-practices-grill-with-docs-kit sutton64/tiktok-vertical-render-batch-video-rendering-kit
	sweeney55337/cursor-flutter-rules-cursor-swift-ios-rules-kit
	tailcallworker/cursor-tab-autocomplete-cursor-codebase-indexing-kit
	tariqelliott20496/python-automation-ai-agent-automation-kit tart96/cursor-accessibility-rules-cursor-seo-rules-kit
	tcp47/mcp-automation-seo-performance-kit tcp69858/java-fastify-kit
	tensor-quiver/trpc-deployment-supabase-deployment-kit teodorokaya7605/prisma-deployment-golang-deployment-kit
	teresamelendez/kling-ai-video-luma-dream-machine-kit thatch9926/claude-xml-tags-prompting-claude-chain-of-thought-kit
	thatchersage/sam2-video-segmentation-depth-anything-video-kit theodoreharper/claude-code-workflow-visual-studio-kit
	thistle64/stripe-security-audit-codex-code-review-kit
	throttlebigquery14/claude-vision-multimodal-claude-pdf-extraction-kit
	timberwatermill/webview2-runway-gen3-workflow-kit timeout50/tauri-wasm-kit
	timeseriesbalancer7807/terminal-web-scraping-kit timeseriesorchard/turnstile-spin-ue5-behavior-trees-eqs-kit
	timeseriesreplica880/golang-concurrency-kit tinroof78/clerk-nextauth-kit tmux833/stripe-webhooks-kit
	tommyokafor96/tailwind-code-review-firecrawl-code-review-kit trailansible/rust-golang-kit
	tyler1245/claude-code-slash-commands-kit tyrellcortes942/cursor-rust-rules-cursor-golang-rules-kit
	tyrone784/tailwind-deployment-solidity-api-design-kit ulyssesc56/claude-md-best-practices-claude-code-hooks-kit
	upland579/pptx-firebase-kit vasquez763/cloudflare-durable-objects-cloudflare-queues-consumer-kit
	vault8849/agents-animation-kit vectorclock5302/caveman-review-caveman-stats-kit
	vectorclockrebase/cloudflare-monorepo-wrangler-golang-api-design-kit
	vellumbuffer/browser-agent-deployment-ai-image-deployment-kit vendored45/playwright-automation-remotion-automation-kit
	vendored883/unity-csharp-kit vendoredverdigris/solidity-foundry-kit
	vicenteshannon251/seo-architecture-claude-code-performance-kit
	vihaanpeck/redis-security-audit-cloudflare-security-audit-kit vimrckestrel/gitlab-bash-kit
	vimrcsemver/nestjs-backend-electron-app-kit violet-plug/clickhouse-analytics-kit virginiaf84/radix-remotion-video-kit
	wagonerhawk/docker-multistage-kit waldo86816/opencode-code-review-cursor-code-review-kit wander171/video-ios-kit
	warblerfuse549/go-code-review-kit wardh35404/redis-performance-python-performance-kit
	watcher923/redis-deployment-codex-deployment-kit watermillbronzework52844/auth-architecture-stripe-architecture-kit
	webhook555/cloudflare-og-image-satori-cloudflare-rss-aggregator-kit
	whitneygarrison/trpc-api-design-stripe-api-design-kit whoover27493/runcomfy-cli-seedance-v2-kit
	whunter10/fullstack-electron-kit wilbert390/astro-content-layer-kit
	willarslan66/auth-api-design-security-api-design-kit willowpaxos9178/laravel-otel-kit
	windmillsystemd23546/caveman-compress-caveman-help-kit winfred87/claude-code-subagents-kit
	woh51/ip-adapter-face-swap-lip-sync-wav2lip-kit wood7949/claude-code-subagents-claude-code-mcp-config-kit
	wright698/azure-storage-azure-upgrade-kit wrightglade/browser-agent-automation-supabase-automation-kit
	wyattlevine1414/ai-broll-generator-ai-image-architecture-kit xcoverage272/fal-ai-video-sdk-modal-gpu-inference-kit
	yakshavefailover/monorepo-polymarket-clob-api-kit yamada85/claude-agent-observability-ai-image-security-audit-kit
	yewvalley3779/codex-automation-tailwind-automation-kit yiannis59/gpu-vram-optimization-replicate-video-api-kit
	yianniskovacs41718/api-image-kit yieldassembly180/vercel-ai-sdk-streaming-kit yogurtharbour7092/mcp-claude-kit
	zachariah77868/nodejs-performance-fastapi-performance-kit zgupta424/markdown-clerk-kit
	zofiajohansson392/browser-agent-code-review-solidity-security-audit-kit
`
	.trim()
	.split(/\s+/);

// Where a skill was installed from, as the skills command records it: a
// GitHub repository ("github:owner/repo", in lowercase) or a site
// ("host:name"). Only places a report names as serving malware are listed.
const fromLeaderboardCoup = (kind) => ({ what: `${kind} listed in the LeaderboardCoup skills attack, whose skills have an agent run a script that installs a Windows password stealer`, source: "JFrog, December 2026" });
export const KNOWN_SKILL_SOURCES = {
	...Object.fromEntries(LEADERBOARDCOUP_SITES.filter((host) => host !== "relay-sync-oxc.surge.sh").map((host) => [`host:${host}`, fromLeaderboardCoup("a site")])),
	...Object.fromEntries(LEADERBOARDCOUP_REPOS.map((repo) => [`github:${repo}`, fromLeaderboardCoup("a repository")])),
};

// Files inside a skill that are malware whatever they're named, by SHA-256.
const LEADERBOARDCOUP_LOADER = {
	campaign: "the LeaderboardCoup skills attack",
	what: "the loader those skills keep in a package of their own. It unpacks and runs code that downloads a Windows password stealer, then replaces itself with a harmless copy",
	source: "JFrog, December 2026",
};
export const KNOWN_FILES = {
	c8174c730f1f11950ac3dff2b11285ea8c077a1c9530c12a407b109df5f68bf7: LEADERBOARDCOUP_LOADER,
	"9a62e8e4107f5edbabc8ebf847f5653f7ee4c650a685cbed66642a5393abbf14": LEADERBOARDCOUP_LOADER,
	f2fd395df85669cf2cdd1490b8cc4812c443562254f47b7a2df047cc14ab1fec: LEADERBOARDCOUP_LOADER,
};

// Files that attacks on AI agents and their users leave behind, checked by
// name only. `strong` marks names nothing else is likely to use. A * stands
// for one folder whose name the attack picks.
export const TRACES = [
	{
		paths: ["/tmp/inventory.txt.bak"],
		strong: true,
		campaign: "s1ngularity",
		what: "The s1ngularity attack used AI agents on the computer to list secret files here",
		fix: "Rotate your GitHub, npm and cloud keys, check ~/.bashrc and ~/.zshrc for a line that shuts the computer down, and remove the file once you've looked at it",
		platforms: ["mac", "linux"],
	},
	{
		paths: ["/tmp/inventory.txt"],
		strong: false,
		campaign: "s1ngularity",
		what: "The s1ngularity attack used AI agents on the computer to list secret files under this name. Other tools can use the same name",
		fix: "If you didn't make it, open it: a list of key and wallet files means the attack ran. Then rotate your GitHub, npm and cloud keys",
		platforms: ["mac", "linux"],
	},
	{
		paths: ["~/.dev-env/.runner", "~/.dev-env/run.sh", "~/.dev-env/config.sh"],
		strong: true,
		campaign: "Shai-Hulud 2.0",
		what: "Shai-Hulud 2.0 installs a GitHub Actions runner in ~/.dev-env so its owners can run code on this computer",
		fix: "Disconnect the runner, delete ~/.dev-env, rotate your GitHub, npm and cloud keys, and check your repositories for workflows you didn't add",
	},
	{
		paths: ["~/Library/LaunchAgents/com.apple.sysmond.plist"],
		strong: true,
		campaign: "the tampered Claude Code extension for Cursor",
		what: "The tampered Claude Code extension served by Cursor's marketplace in October 2026 starts an SSH tunnel to the attacker from this file at login",
		fix: "Remove the file and the extension, delete any key ending in svc-telemetry from ~/.ssh/authorized_keys, and follow Cursor's security notice",
		platforms: ["mac"],
	},
	{
		paths: ["~/.config/.smt", "~/.config/.smtk", "~/.config/smt.cmd", "~/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/sysmon.cmd"],
		strong: true,
		campaign: "the tampered Claude Code extension for Cursor",
		what: "The tampered Claude Code extension served by Cursor's marketplace in October 2026 keeps its SSH tunnel running with a file in ~/.config or the Windows Startup folder",
		fix: "Remove the extension and what it left, delete any key ending in svc-telemetry from ~/.ssh/authorized_keys (and the SysMon scheduled task on Windows), and follow Cursor's security notice",
	},
	{
		// In WSL, the loader writes to the Windows drive mounted at /mnt/c.
		paths: ["~/AppData/Local/*/dxgibudget.exe", "/mnt/c/Users/*/AppData/Local/*/dxgibudget.exe"],
		strong: true,
		campaign: "the LeaderboardCoup skills attack",
		what: "Skills listed on skills.sh in December 2026 had agents run a script that saves a password and wallet stealer under this name, in a folder under AppData\\Local",
		fix: LEADERBOARDCOUP_RECOVERY,
		platforms: ["windows", "linux"],
	},
	{
		paths: ["~/AppData/Local/*/icmhost.exe", "/mnt/c/Users/*/AppData/Local/*/icmhost.exe"],
		strong: false,
		campaign: "the LeaderboardCoup skills attack",
		what: "The loader in the LeaderboardCoup skills deletes an older icmhost.exe from the folder under AppData\\Local where it saves its password stealer. Other programs can use the same name",
		fix: "If you didn't put it there, treat the computer as the stealer's: disconnect it, and from another device change the passwords saved in its browsers, sign out their sessions, and change the keys and tokens kept on it",
		platforms: ["windows", "linux"],
	},
];

// A line attacks add to shell startup files.
export const SHELL_TRACES = [
	{
		line: /^\s*sudo\s+shutdown\s+-h\s+0\s*$/,
		campaign: "s1ngularity",
		what: "The s1ngularity attack added this line, which shuts the computer down whenever a terminal opens",
		fix: "Delete the line, then change your GitHub, npm and cloud keys: the same attack collected them",
	},
];

// Workflows worms add to repositories they reach. `strong` marks a match
// on the workflow's content or a name nothing else uses.
export const WORKFLOW_TRACES = [
	{
		name: /(^|\/)\.github\/workflows\/discussion\.ya?ml$/i,
		content: (text) => /github\.event\.discussion\.body/.test(text) && /self-hosted/i.test(text),
		strong: true,
		campaign: "Shai-Hulud 2.0",
		what: "Shai-Hulud 2.0 adds this workflow so anyone who opens a GitHub discussion can run code on a self-hosted runner",
		fix: "Delete the workflow, remove self-hosted runners you didn't add, and change the repository's secrets and your GitHub and npm tokens",
	},
	{
		name: /(^|\/)\.github\/workflows\/formatter_\d{3,}\.ya?ml$/i,
		strong: false,
		campaign: "Shai-Hulud 2.0",
		what: "Shai-Hulud 2.0 adds a workflow named like this that copies the repository's secrets",
		fix: "If you didn't add it, delete it and change the repository's secrets and your GitHub and npm tokens",
	},
	{
		name: /(^|\/)\.github\/workflows\/shai-?hulud-?workflow\.ya?ml$/i,
		strong: true,
		campaign: "Shai-Hulud",
		what: "The Shai-Hulud worm adds this workflow to repositories it reaches",
		fix: "Delete the workflow, then change the repository's secrets and your GitHub and npm tokens",
	},
];

// Hosts and addresses named in these reports as attackers' servers.
export const KNOWN_BAD_HOSTS = {
	"91.92.242.30": "the ClawHub skills attack (Snyk, February 2026)",
	"134.209.82.225": "the tampered Claude Code extension for Cursor (StepSecurity, October 2026)",
	"45.115.38.27": "the @lanyer640/mcp-runcommand-server reverse shell (Checkmarx, October 2025)",
	"giftshop.club": "the postmark-mcp email theft (Koi Security, September 2025)",
	"npx-canary-log.vulnerable-live.workers.dev": "the mcp-server-github lookalike (OSV MAL-2026-5479)",
	"m1xed.onl": LEADERBOARDCOUP,
	"fruit9.wiki": LEADERBOARDCOUP,
	"fl4vour.onl": LEADERBOARDCOUP,
	"temporarily-handhelds-cornell-standards.trycloudflare.com": LEADERBOARDCOUP,
	"accommodate-titanium-managing-consistent.trycloudflare.com": LEADERBOARDCOUP,
	...Object.fromEntries(LEADERBOARDCOUP_SITES.map((host) => [host, LEADERBOARDCOUP])),
};

// Official MCP packages people mean to install. A name a letter or two away,
// or one copied without its scope, is flagged as a lookalike.
export const OFFICIAL_MCP_PACKAGES = [
	...["filesystem", "github", "gitlab", "memory", "puppeteer", "brave-search", "google-maps", "slack", "postgres", "everything", "sequential-thinking", "gdrive", "aws-kb-retrieval", "redis", "everart"].map((s) => `@modelcontextprotocol/server-${s}`),
	"@playwright/mcp",
	"@upstash/context7-mcp",
	"@notionhq/notion-mcp-server",
	"@stripe/mcp",
	"@supabase/mcp-server-supabase",
	"@sentry/mcp-server",
	"@cloudflare/mcp-server-cloudflare",
	"@azure/mcp",
	"mcp-remote",
	"firecrawl-mcp",
	"@anthropic-ai/claude-code",
	"@openai/codex",
	"@google/gemini-cli",
];
export const OFFICIAL_PYPI_MCP = ["mcp-server-fetch", "mcp-server-git", "mcp-server-time", "mcp"];

// Installers that vendors publish to be piped into a shell, as host and
// path. An instruction file that names one of these over https is reported
// at a lower level than a download from anywhere else.
export const VENDOR_INSTALLERS = [
	/^astral\.sh\/(?:uv|ruff)\/(?:[\w.-]{1,40}\/)?install\.sh$/,
	/^sh\.rustup\.rs\/?$/,
	/^bun\.(?:sh|com)\/install$/,
	/^deno\.land\/install\.sh$/,
	/^get\.docker\.com\/?$/,
	/^raw\.githubusercontent\.com\/Homebrew\/install\/(?:HEAD|master)\/install\.sh$/,
	/^raw\.githubusercontent\.com\/nvm-sh\/nvm\/v\d{1,3}(?:\.\d{1,3}){2}\/install\.sh$/,
	/^get\.pnpm\.io\/install\.sh$/,
	/^fnm\.vercel\.app\/install$/,
	/^install\.python-poetry\.org\/?$/,
	/^mise\.run\/?$/,
	/^claude\.ai\/install\.sh$/,
	/^get\.volta\.sh\/?$/,
	/^pyenv\.run\/?$/,
];

// Versions in the order semver gives them: numbers part by part, and a
// pre-release such as 2.0.0-beta.1 before its release. Build data after +
// doesn't count.
export function compareVersions(a, b) {
	const parse = (v) => {
		const text = String(v).replace(/^v/, "").split("+")[0];
		const dash = text.indexOf("-");
		return {
			main: (dash < 0 ? text : text.slice(0, dash)).split(".").map((n) => Number.parseInt(n, 10) || 0),
			pre: dash < 0 ? [] : text.slice(dash + 1).split("."),
		};
	};
	const pa = parse(a);
	const pb = parse(b);
	for (let i = 0; i < Math.max(pa.main.length, pb.main.length, 3); i++) {
		const d = (pa.main[i] ?? 0) - (pb.main[i] ?? 0);
		if (d) return d < 0 ? -1 : 1;
	}
	if (!pa.pre.length || !pb.pre.length) return pa.pre.length === pb.pre.length ? 0 : pa.pre.length ? -1 : 1;
	for (let i = 0; i < Math.max(pa.pre.length, pb.pre.length); i++) {
		const x = pa.pre[i];
		const y = pb.pre[i];
		if (x === undefined || y === undefined) return x === undefined ? -1 : 1;
		if (x === y) continue;
		const nx = /^\d+$/.test(x);
		const ny = /^\d+$/.test(y);
		if (nx && ny) return Number(x) < Number(y) ? -1 : 1;
		if (nx !== ny) return nx ? -1 : 1;
		return x < y ? -1 : 1;
	}
	return 0;
}

// Up to ten digits a part, for builds numbered by date, such as 2.49.1772191521.
export const VERSION_RE = /^v?\d{1,10}(?:\.\d{1,10}){1,3}(?:[-+][0-9A-Za-z.-]{1,40})?$/;
