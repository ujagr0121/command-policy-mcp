import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
function loadPolicy(policyPath) {
    const raw = fs.readFileSync(policyPath, "utf8");
    const json = JSON.parse(raw);
    if (!json || typeof json !== "object") {
        throw new Error("Invalid command policy: not an object");
    }
    if (!json.project || !json.commands) {
        throw new Error("Invalid command policy: missing required fields");
    }
    return json;
}
function resolveProjectRoot(policyPath, project) {
    const policyDir = path.dirname(policyPath);
    const rootRel = project.root || ".";
    return path.resolve(policyDir, rootRel);
}
function resolveCwd(root, project, requestedCwd) {
    if (project.lockToRoot) {
        return root;
    }
    if (!requestedCwd) {
        return root;
    }
    const resolvedRequested = path.resolve(requestedCwd);
    const normalizedRoot = path.resolve(root);
    if (!resolvedRequested.startsWith(normalizedRoot + path.sep) && resolvedRequested !== normalizedRoot) {
        throw new Error(`Requested cwd "${requestedCwd}" is outside of project root "${normalizedRoot}"`);
    }
    return resolvedRequested;
}
function findCommand(policy, id) {
    const cmd = policy.commands.find((c) => c.id === id);
    if (!cmd) {
        throw new Error(`Command with id "${id}" is not defined in policy`);
    }
    return cmd;
}
function buildArgs(cmd, extraArgsInput) {
    const finalArgs = [];
    const extraArgs = [...(extraArgsInput ?? [])];
    if (cmd.args) {
        for (const spec of cmd.args) {
            if (typeof spec === "string") {
                finalArgs.push(spec);
            }
            else if (spec.type === "regex") {
                if (extraArgs.length === 0) {
                    throw new Error(`Command "${cmd.id}" requires an argument matching /${spec.pattern}/ but none was provided`);
                }
                const candidate = extraArgs.shift();
                const re = new RegExp(spec.pattern, spec.flags ?? "");
                if (!re.test(candidate)) {
                    throw new Error(`Argument "${candidate}" does not match required pattern /${spec.pattern}/ for command "${cmd.id}"`);
                }
                finalArgs.push(candidate);
            }
            else {
                // Should never happen with current schema, but keep defensive.
                throw new Error(`Unsupported arg spec for command "${cmd.id}"`);
            }
        }
    }
    if (extraArgs.length > 0) {
        if (cmd.allowExtraArgs === false) {
            throw new Error(`Command "${cmd.id}" does not allow extra arguments, but ${extraArgs.length} were provided`);
        }
        finalArgs.push(...extraArgs);
    }
    return finalArgs;
}
function checkForbiddenArgs(cmd, args) {
    if (!cmd.forbiddenArgs || cmd.forbiddenArgs.length === 0) {
        return;
    }
    for (const spec of cmd.forbiddenArgs) {
        if (spec.type !== "regex")
            continue;
        const re = new RegExp(spec.pattern, spec.flags ?? "");
        for (const arg of args) {
            if (re.test(arg)) {
                throw new Error(`Argument "${arg}" is forbidden by policy for command "${cmd.id}"`);
            }
        }
    }
}
function isPathLike(arg) {
    const trimmed = arg.trim();
    if (!trimmed || trimmed.startsWith("-")) {
        return false;
    }
    if (trimmed === "." || trimmed === "..") {
        return true;
    }
    if (trimmed.startsWith("./") || trimmed.startsWith("../")) {
        return true;
    }
    if (trimmed.includes("/")) {
        return true;
    }
    return false;
}
function checkBlockedPaths(project, root, args) {
    if (!project.blocked || project.blocked.length === 0) {
        return;
    }
    for (const arg of args) {
        if (!isPathLike(arg))
            continue;
        let valueToCheck = arg;
        if (path.isAbsolute(arg)) {
            valueToCheck = path.relative(root, arg);
        }
        for (const rule of project.blocked) {
            const re = new RegExp(rule.pattern, rule.flags ?? "");
            if (re.test(valueToCheck)) {
                throw new Error(`Argument "${arg}" matches blocked path pattern /${rule.pattern}/`);
            }
        }
    }
}
function buildEnvWithNetworkPolicy(policy, baseEnv) {
    // Placeholder for future network controls (HTTP_PROXY, NO_PROXY, etc.).
    // Currently returns the environment unchanged to keep semantics simple.
    void policy.network;
    return { ...baseEnv };
}
function applyOutputMasks(policy, text) {
    if (!text)
        return text;
    const output = policy.output;
    const masks = output?.masks ?? [];
    const defaultMask = output?.defaultMask ?? "[MASKED]";
    let result = text;
    for (const mask of masks) {
        const re = new RegExp(mask.pattern, mask.flags ?? "g");
        const replacement = mask.replacement ?? defaultMask;
        result = result.replace(re, replacement);
    }
    return result;
}
export function runPolicyCommand(options) {
    const policy = loadPolicy(options.policyPath);
    const root = resolveProjectRoot(options.policyPath, policy.project);
    const cwd = resolveCwd(root, policy.project, options.cwd);
    const cmd = findCommand(policy, options.id);
    const args = buildArgs(cmd, options.args);
    checkForbiddenArgs(cmd, args);
    checkBlockedPaths(policy.project, root, args);
    const env = buildEnvWithNetworkPolicy(policy, process.env);
    const result = spawnSync(cmd.executable, args, {
        cwd,
        env,
        encoding: "utf8",
    });
    const stdoutRaw = result.stdout ?? "";
    const stderrRaw = result.stderr ?? "";
    const stdout = applyOutputMasks(policy, String(stdoutRaw));
    const stderr = applyOutputMasks(policy, String(stderrRaw));
    const exitCode = typeof result.status === "number"
        ? result.status
        : result.error
            ? 1
            : 0;
    return {
        id: options.id,
        executable: cmd.executable,
        args,
        cwd,
        exitCode,
        stdout,
        stderr,
    };
}
