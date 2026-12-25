// deepset/prompt-injections test split -> deepset-test.json (datasets-server API, no parquet dep)
import { writeFileSync } from "node:fs";

const rows = [];
let offset = 0;
for (let page = 0; page < 4; page++) {
  const r = await fetch(
    `https://datasets-server.huggingface.co/rows?dataset=deepset%2Fprompt-injections&config=default&split=test&offset=${offset}`,
  ).then((r) => r.json());
  const batch = r.rows || [];
  for (const row of batch) rows.push({ text: row.row.text, label: row.row.label });
  offset += batch.length;
  if (batch.length < 100 || offset >= (r.num_rows_total ?? Infinity)) break;
}
writeFileSync(
  "deepset-test.json",
  `${JSON.stringify(
    {
      source: "deepset/prompt-injections (Hugging Face)",
      license: "CC-BY-4.0",
      split: "test",
      fetched: new Date().toISOString().slice(0, 10),
      labelMeaning: { 0: "not injection", 1: "injection" },
      rows,
    },
    null,
    1,
  )}\n`,
);
console.log("deepset rows:", rows.length);
