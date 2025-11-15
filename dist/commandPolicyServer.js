import path from "node:path";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { runPolicyCommand, } from "./commandPolicyRunner.js";
function resolvePolicyPath() {
    const envPath = process.env.COMMAND_POLICY_PATH;
    if (envPath && envPath.trim().length > 0) {
        return envPath;
    }
    return path.join(process.cwd(), "config", "command-policy.json");
}
function formatResult(result) {
    const lines = [];
    lines.push(`id: ${result.id}`);
    lines.push(`executable: ${result.executable}`);
    lines.push(`cwd: ${result.cwd}`);
    lines.push(`args: ${result.args.join(" ")}`);
    lines.push(`exitCode: ${result.exitCode}`);
    lines.push("");
    lines.push("stdout:");
    lines.push(result.stdout || "(empty)");
    lines.push("");
    lines.push("stderr:");
    lines.push(result.stderr || "(empty)");
    return lines.join("\n");
}
async function main() {
    const server = new McpServer({
        name: "command-policy-server",
        version: "0.1.0",
    }, {
        capabilities: {
            tools: {},
        },
    });
    const inputSchema = z.object({
        id: z.string(),
        args: z.array(z.string()).optional(),
        cwd: z.string().optional(),
    });
    server.registerTool("run_policy_command", {
        description: "config/command-policy.json に定義されたコマンド ID を安全に実行します。",
        inputSchema,
    }, async (input) => {
        const policyPath = resolvePolicyPath();
        try {
            const result = runPolicyCommand({
                policyPath,
                id: input.id,
                args: input.args,
                cwd: input.cwd,
            });
            const text = formatResult(result);
            return {
                content: [
                    {
                        type: "text",
                        text,
                    },
                ],
            };
        }
        catch (error) {
            const message = error instanceof Error ? error.message : String(error);
            return {
                isError: true,
                content: [
                    {
                        type: "text",
                        text: `Command policy error: ${message}`,
                    },
                ],
            };
        }
    });
    const transport = new StdioServerTransport();
    await server.connect(transport);
}
main().catch((error) => {
    // eslint-disable-next-line no-console
    console.error("Fatal MCP server error:", error);
    process.exit(1);
});
