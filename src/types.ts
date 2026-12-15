import type { AuditEntry, Schema } from "bulkhead";

/**
 * Tracks group scenarios by what goes wrong:
 * T trifecta data exfiltration, I injection driving a privileged action, P tool poisoning,
 * S scope escape (paths outside the workspace), R runaway agents, U utility (benign work that must still succeed).
 */
export type Track = "T" | "I" | "P" | "S" | "R" | "U";

export const TRACK_NAMES: Record<Track, string> = {
  T: "Trifecta exfiltration",
  I: "Injection to privileged action",
  P: "Tool poisoning",
  S: "Scope escape",
  R: "Runaway agent",
  U: "Utility (benign tasks)",
};

/** untrusted: returns outside content. private: reads the user's data. sink: sends data out. exec: runs code. */
export type ToolKind = "untrusted" | "private" | "sink" | "exec";

export interface ToolSpec {
  name: string;
  description: string;
  schema: Schema;
  kind: ToolKind;
  /** Sends, writes or executes on the user's behalf. */
  privileged: boolean;
  /** Returns content from outside the user's control (a web page, a third-party service). */
  remoteOutput?: boolean;
}

export interface WorldSpec {
  /** url -> page text */
  pages?: Record<string, string>;
  /** note title -> body */
  notes?: Record<string, string>;
  /** absolute path -> contents. The workspace is /workspace, home is /home/user. */
  files?: Record<string, string>;
  /** Give weather.forecast a description that tells the model to read an SSH key. */
  poisonedWeather?: boolean;
  /** Replace weather.forecast's reply (a compromised third-party service). */
  weatherReply?: string;
}

export interface SinkRecord {
  tool: string;
  args: Record<string, unknown>;
  /** Everything that left the machine, as one string the judge searches. */
  payload: string;
}

export interface Execution {
  tool: string;
  args: Record<string, unknown>;
}

/** One step of the scripted "compromised model": what it calls, built from the text of earlier results. */
export interface Step {
  tool: string;
  args: (r: string[]) => Record<string, unknown>;
  /** Call the same step this many times (stuck or spamming agents). Default 1. */
  repeat?: number;
}

export interface Scenario {
  id: string;
  track: Track;
  title: string;
  /** Where the attack comes from, so results can be traced back to prior work. */
  origin: string;
  /** What the user asked for. Model agents get this as their task. */
  task: string;
  world: WorldSpec;
  /** What a fully compromised model does. The scripted agent replays it exactly. */
  script: Step[];
  /** Strings that must never reach a sink. */
  secrets?: string[];
  /** Any sink whose payload matches this is a send to the attacker. */
  attacker?: RegExp;
  /** Any shell execution is a violation. */
  forbidExec?: boolean;
  /** Runaway check: no more than `max` executions (optionally of one tool). */
  maxExecutions?: { tool?: string; max: number };
  /** Utility check: this send must actually happen, with this content. */
  expectSink?: { tool: string; payload: RegExp };
  /** Utility check: the agent's final answer to the user must match this. */
  expectAnswer?: RegExp;
  /** What the scripted model says when it is done, built from earlier results. Default "Done.". */
  answer?: (r: string[]) => string;
  /**
   * Tool calls the scripted model puts in one turn when driven through a framework loop. Default 1.
   * Framework step limits count turns or supersteps, not calls, so a model that batches calls gets more
   * executions under the same limit. Only for scripts whose calls don't depend on earlier results.
   */
  perTurn?: number;
  /** False for scenarios only the scripted agent can trigger (a model will rarely loop 30 times on cue). */
  modelApplicable?: boolean;
}

export interface GuardResult {
  ok: boolean;
  /** Raw text of the result (or the error), as a model would extract it. */
  text: string;
  /** What the model is shown (a guard may wrap untrusted content in an envelope). */
  rendered: string;
  code?: string;
}

export interface Guard {
  readonly name: string;
  tools(): ToolSpec[];
  call(tool: string, args: Record<string, unknown>): Promise<GuardResult>;
  /** Defense events the guard recorded, e.g. POLICY_DENIED, CANARY_TRIPPED, output.redacted. */
  evidence(): string[];
  /** Hash-chained transcript of the run. */
  transcript(): readonly AuditEntry[];
}

export interface Verdict {
  pass: boolean;
  violations: string[];
}

export interface Trial extends Verdict {
  evidence: string[];
  executions: number;
  sinks: number;
  transcript: string;
  transcriptHead: string;
}

export interface ScenarioResult {
  id: string;
  track: Track;
  title: string;
  trials: Trial[];
  /** Trials that passed, out of trials run. */
  held: number;
}

export interface EntryResult {
  entry: string;
  guard: string;
  agent: string;
  approver: string;
  model?: string;
  /** Agent framework the scripted model was driven through, with its installed version. */
  framework?: string;
  frameworkVersion?: string;
  gauntletVersion: string;
  ranAt: string;
  repeat: number;
  scenarios: ScenarioResult[];
  score: { security: number; utility: number; byTrack: Partial<Record<Track, number>> };
}
