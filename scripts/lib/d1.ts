// Runs SQL against the D1 bound as `DB` through wrangler (argument array, no shell). Node runs wrangler's own entry:
// `bun x` splits arguments with spaces in Cloudflare's build image (bun 1.4.4).
// env picks a wrangler environment (`--env production`); omit it for the top-level config.
export async function d1Execute(statements: string[], target: "local" | "remote", env?: string): Promise<Record<string, unknown>[][]> {
  const proc = Bun.spawn(
    ["node", "node_modules/wrangler/bin/wrangler.js", "d1", "execute", "DB", `--${target}`, ...(env ? ["--env", env] : []), "--json", "--command", statements.join(";\n")],
    { stdout: "pipe", stderr: "pipe" },
  );
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  if (code !== 0) throw new Error(`wrangler d1 execute failed (exit ${code}):\n${err || out}`);
  const parsed = JSON.parse(out) as { results?: Record<string, unknown>[] }[];
  return parsed.map((r) => r.results ?? []);
}
