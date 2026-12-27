// The guard of seed-preview: it may only ever write to the previews database.

type D1 = { binding?: string; database_name?: string; database_id?: string };
type Scope = { d1_databases?: D1[] };
export type WranglerConfig = Scope & { env?: { preview?: Scope; production?: Scope & { previews?: Scope } } };

const db = (scope: Scope | undefined) => scope?.d1_databases?.find((d) => d.binding === "DB");

/** The D1 that `--env preview` writes to. Throws unless it is what previews bind and nothing else. */
export function checkPreviewTarget(config: WranglerConfig): { name: string; id: string } {
  const target = db(config.env?.preview);
  const previews = db(config.env?.production?.previews);
  const production = db(config.env?.production);
  if (!target?.database_id || !target.database_name) throw new Error("wrangler.jsonc env.preview has no D1 `DB` with a name and id");
  if (!production?.database_id) throw new Error("wrangler.jsonc env.production has no D1 id to compare with");
  const live = [...(config.d1_databases ?? []), ...(config.env?.production?.d1_databases ?? [])];
  if (live.some((d) => d.database_id === target.database_id || d.database_name === target.database_name)) {
    throw new Error("wrangler.jsonc env.preview names a production database");
  }
  if (previews?.database_id !== target.database_id) throw new Error("wrangler.jsonc env.preview and env.production.previews name different databases");
  return { name: target.database_name, id: target.database_id };
}
