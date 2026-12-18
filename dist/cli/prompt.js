import { readFileSync } from "node:fs";
import { createInterface } from "node:readline";
/**
 * Asks on the terminal (hidden input for secrets). When stdin isn't a terminal, answers are read
 * line by line from stdin instead, which makes the CLI scriptable: `printf 'pw\npw\n' | bitwarden-mcp vault init`.
 */
export class TerminalPrompter {
    lines = null;
    async ask(question, opts = {}) {
        if (!process.stdin.isTTY) {
            if (!this.lines)
                this.lines = readFileSync(0, "utf8").split(/\r?\n/);
            return this.lines.shift() ?? "";
        }
        const rl = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
        if (opts.hidden) {
            const out = rl;
            out._writeToOutput = (s) => {
                if (s.startsWith(question) || s === "\r\n" || s === "\n")
                    process.stderr.write(s.startsWith(question) ? question : s);
            };
        }
        try {
            return await new Promise((resolve) => rl.question(question, resolve));
        }
        finally {
            rl.close();
            if (opts.hidden)
                process.stderr.write("\n");
        }
    }
}
/** Fixed answers, for tests. */
export class ScriptedPrompter {
    answers;
    constructor(answers) {
        this.answers = answers;
    }
    async ask() {
        const a = this.answers.shift();
        if (a === undefined)
            throw new Error("no more scripted answers");
        return a;
    }
}
