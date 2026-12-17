// Run from the PII-Shield nodejs-v2 checkout with node --import tsx.
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {readFileSync} from 'node:fs';
const load = name => import(pathToFileURL(resolve('src/engine', name + '.ts')));
const {PIIEngine} = await load('pii-engine');
const ner = await load('ner-backend');
await ner.initNer();
if (!ner.isNerReady()) throw Error(ner.getNerError());
if (process.argv.includes('--setup')) process.exit(0);
const engine = PIIEngine.getInstance();
const results = {};
for (const {id,text} of JSON.parse(readFileSync(0,'utf8'))) {
  const before = ner.getNerStats().calls;
  const hits = await engine.detect(text);
  const {calls,lastError} = ner.getNerStats();
  if (lastError || calls <= before) throw Error(lastError || 'No inference for '+id);
  const offset = n => {
    if (!Number.isInteger(n) || n<0 || n>text.length ||
        (n && /[\uD800-\uDBFF]/.test(text[n-1]) && /[\uDC00-\uDFFF]/.test(text[n])))
      throw Error('Invalid UTF-16 offset in '+id);
    return [...text.slice(0,n)].length;
  };
  results[id] = hits.map(h => [offset(h.start),offset(h.end),h.type]);
}
console.log(JSON.stringify(results));
process.exitCode = 0;
