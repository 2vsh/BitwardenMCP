import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";

export interface Prompter {
  ask(question: string, opts?: { hidden?: boolean }): Promise<string>;
}

/**
 * Asks on the terminal (hidden input for secrets). When stdin isn't a terminal, answers are read
 * line by line from stdin instead, which makes the CLI scriptable: `printf 'pw\npw\n' | bitwarden-mcp vault init`.
 */
export class TerminalPrompter implements Prompter {
  private lines: string[] | null = null;

  async ask(question: string, opts: { hidden?: boolean } = {}): Promise<string> {
    if (!process.stdin.isTTY) {
      if (!this.lines) this.lines = readFileSync(0, "utf8").split(/\r?\n/);
      return this.lines.shift() ?? "";
    }
    const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
    if (opts.hidden) {
      const out = rl as unknown as { _writeToOutput: (s: string) => void; output: NodeJS.WritableStream };
      out._writeToOutput = (s: string) => {
        if (s.startsWith(question) || s === "\r\n" || s === "\n") process.stderr.write(s.startsWith(question) ? question : s);
      };
    }
    try {
      return await new Promise<string>((resolve) => rl.question(question, resolve));
    } finally {
      rl.close();
      if (opts.hidden) process.stderr.write("\n");
    }
  }
}

/** Fixed answers, for tests. */
export class ScriptedPrompter implements Prompter {
  constructor(private readonly answers: string[]) {}
  async ask(): Promise<string> {
    const a = this.answers.shift();
    if (a === undefined) throw new Error("no more scripted answers");
    return a;
  }
}
