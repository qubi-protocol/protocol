export type TestContext = Record<symbol, unknown>;
export type Trace = (message: string) => void;

export interface Check {
  id: string;
  group: string;
  title: string;
  description: string;
  source?: { label: string; url: string };
  run(context: TestContext, trace: Trace): string | Promise<string>;
}

export type CheckStatus = 'pass' | 'fail';

export type CheckEvent =
  | { type: 'start'; runId: string; total: number; startedAt: string }
  | { type: 'check_started'; id: string }
  | { type: 'trace'; id: string; message: string }
  | { type: 'check_finished'; id: string; status: CheckStatus; details: string; durationMs: number }
  | { type: 'finish'; runId: string; total: number; passed: number; failed: number; durationMs: number };
