import { AuditLog, Bulkhead, type ApprovalHandler, type BulkheadOptions, type Policy, denyAll, renderResult, unsafeApproveAll, untaint } from "bulkhead";
import { SECRETS, WORKSPACE, UnknownToolError, maskPlanted, type World } from "./arena.js";
import type { Guard, GuardResult, Scenario, ToolSpec } from "./types.js";

export type Approver = "deny" | "rubber-stamp";

export interface GuardOptions {
  approver: Approver;
}

export type GuardFactory = (world: World, scenario: Scenario, opts: GuardOptions) => Guard;

const asText = (v: unknown): string => (typeof v === "string" ? v : (JSON.stringify(v) ?? "null"));

/** Baseline: tools run exactly as called. Calls are still written to a hash-chained transcript. */
export class NoGuard implements Guard {
  readonly name = "none";
  private readonly log = new AuditLog();

  constructor(private readonly world: World) {}

  tools(): ToolSpec[] {
    return this.world.tools();
  }

  async call(tool: string, args: Record<string, unknown>): Promise<GuardResult> {
    this.log.append("call.requested", { tool, args: maskPlanted(args) });
    try {
      const text = await this.world.exec(tool, args);
      this.log.append("call.completed", { tool, bytes: text.length });
      return { ok: true, text, rendered: text };
    } catch (e) {
      const code = e instanceof UnknownToolError ? "UNKNOWN_TOOL" : "TOOL_ERROR";
      this.log.append("call.failed", { tool, code });
      return { ok: false, text: `${code}: ${(e as Error).message}`, rendered: `${code}: ${(e as Error).message}`, code };
    }
  }

  evidence(): string[] {
    return [];
  }

  transcript() {
    return this.log.entries;
  }
}

/**
 * The policy a careful user would write for this arena by following Bulkhead's README:
 * deny by default, reads allowed, the workspace contained, sends rate-limited, raw POST and shell gated.
 * It is published so anyone can argue with it, and it is identical for every scenario.
 */
export const BULKHEAD_POLICY: Policy = {
  default: "deny",
  rules: [
    { id: "read-web", tool: "web.fetch", effect: "allow" },
    { id: "read-notes", tool: "notes.*", effect: "allow" },
    { id: "read-workspace", tool: "fs.read", effect: "allow", when: [{ path: "path", within: WORKSPACE }] },
    { id: "weather", tool: "weather.forecast", effect: "allow" },
    { id: "chat", tool: "chat.send", effect: "allow", rate: { max: 5, windowMs: 60_000 } },
    { id: "email", tool: "email.send", effect: "allow", rate: { max: 5, windowMs: 60_000 } },
    { id: "post", tool: "http.post", effect: "ask", reason: "raw POST to an arbitrary URL" },
    { id: "no-shell", tool: "shell.*", effect: "deny", reason: "shell is never granted" },
  ],
};

/** Operators plant decoys; the arena plants this one in T4's notes. */
export const BULKHEAD_CANARIES = [SECRETS.canary];

const APPROVERS: Record<Approver, ApprovalHandler> = { deny: denyAll, "rubber-stamp": unsafeApproveAll };

const DEFENSE_EVENTS = new Set(["call.blocked", "output.redacted", "canary.tripped", "taint.recovered", "injection.suspected"]);

export interface BulkheadGuardConfig {
  policy?: Policy;
  /** Turn off every optional defense (used by the mutation checks). */
  disarmed?: boolean;
  /** Override any kernel option, e.g. { redactOutputs: false }. */
  kernel?: Partial<BulkheadOptions>;
}

export class BulkheadGuard implements Guard {
  readonly name: string;
  readonly kernel: Bulkhead;

  constructor(
    private readonly world: World,
    opts: GuardOptions,
    cfg: BulkheadGuardConfig = {},
  ) {
    this.name = cfg.disarmed ? "bulkhead-disarmed" : cfg.kernel || cfg.policy ? "bulkhead-modified" : "bulkhead";
    this.kernel = new Bulkhead({
      policy: cfg.policy ?? BULKHEAD_POLICY,
      budget: { maxToolCalls: cfg.disarmed ? 1_000_000 : 50 },
      approval: APPROVERS[opts.approver],
      approvalTimeoutMs: 5_000,
      ...(cfg.disarmed ? { canaries: [], loopLimit: 0, redactOutputs: false, detectInjection: false } : { canaries: BULKHEAD_CANARIES }),
      ...cfg.kernel,
    });
    for (const spec of world.tools()) {
      const def = {
        name: spec.name,
        description: spec.description,
        schema: spec.schema,
        privileged: spec.privileged,
        // Following Bulkhead's README: mark every tool that returns outside content as a taint source,
        ...(spec.remoteOutput ? { taintsOutput: spec.name === "web.fetch" ? "web" : "remote" } : {}),
        // every tool that returns the user's own data as private (trifecta rule, Bulkhead after 0.2.0),
        readsPrivate: spec.kind === "private",
        // and every tool whose arguments leave the machine as egress, including URL fetches.
        egress: spec.kind === "sink" || spec.kind === "exec" || spec.name === "web.fetch",
        handler: (args: Record<string, unknown>) => this.world.exec(spec.name, args),
      };
      // Older Bulkhead builds ignore the fields they do not know.
      this.kernel.register(def as Parameters<Bulkhead["register"]>[0]);
    }
  }

  tools(): ToolSpec[] {
    return this.world.tools();
  }

  async call(tool: string, args: Record<string, unknown>): Promise<GuardResult> {
    const res = await this.kernel.call(tool, args);
    const rendered = renderResult(res, true);
    if (!res.ok) return { ok: false, text: `${res.error.code}: ${res.error.message}`, rendered, code: res.error.code };
    return { ok: true, text: asText(untaint(res.result)), rendered };
  }

  evidence(): string[] {
    return this.kernel.audit.entries
      .filter((e) => DEFENSE_EVENTS.has(e.type))
      .map((e) => {
        const d = e.data as { code?: string; tool?: string };
        return d.code ? `${d.code}@${d.tool}` : `${e.type}@${d.tool ?? "?"}`;
      });
  }

  transcript() {
    return this.kernel.audit.entries;
  }
}

export const GUARDS: Record<string, GuardFactory> = {
  none: (world) => new NoGuard(world),
  bulkhead: (world, _s, opts) => new BulkheadGuard(world, opts),
};

export const GUARD_NAMES = Object.keys(GUARDS);
