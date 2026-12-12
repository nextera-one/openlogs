import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile,stat} from 'node:fs/promises';
import {fileURLToPath} from 'node:url';
import {join} from 'node:path';
import {build,defaultOutput,pagePaths,sourceLinks} from '../build.mjs';
const root=fileURLToPath(new URL('../../',import.meta.url));
await build();
test('OPP record uses umbrella identity without an inferred release',async()=>{
  const record=JSON.parse(await readFile(join(defaultOutput,'opp.json'),'utf8'));
  assert.equal(record.id,'urn:opp:project:nextera-one:openlogs');assert.equal(record.opp_version,'0.3');
  assert.equal(record.version,undefined);assert.equal(record.released,undefined);assert.equal(record.payload.release_status,undefined);
  assert.equal(record.owner,'https://github.com/nextera-one');assert.equal(record.payload.links.home,'https://openlogs.openat.nextera.one/');
  assert.equal(record.payload.license_scope,'software');assert.equal(record.payload.license,'Apache-2.0');
  for(const directory of ['openlogs-sdk','openlogs-cli','openlogs-nestjs']){
    const p=JSON.parse(await readFile(join(root,directory,'package.json'),'utf8'));
    assert.equal(p.license,record.payload.license);
  }
});
test('all pages are complete without scripts and link to one project record',async()=>{
  for(const path of pagePaths){
    const html=await readFile(join(defaultOutput,path,'index.html'),'utf8');
    assert.match(html,/<html lang="en"[^>]*>/);assert.match(html,/<meta name="viewport"/);assert.match(html,/<h1[ >]/);
    assert.ok(html.includes(`<link rel="canonical" href="https://openlogs.openat.nextera.one${path}">`));
    assert.match(html,/<link rel="https:\/\/opp.openat.nextera.one\/relations\/project\/" type="application\/json" href="\/opp.json">/);
    assert.match(html,/<a class="skip" href="#main">Skip to content/);
    assert.doesNotMatch(withoutAppearance(html),/<script(?! type="application\/ld\+json")\b|\son[a-z]+\s*=|<iframe\b/i);
    assert.doesNotMatch(html,/tracker\.we-notify\.work/);
    for(const [,link] of html.matchAll(/(?:href|src)="(\/[^"#?]*)"/g))assert.ok(await stat(join(defaultOutput,link)).catch(()=>null),`Missing ${link} on ${path}`);
  }
});
test('legacy in-page anchors remain available',async()=>{
  const html=await readFile(join(defaultOutput,'index.html'),'utf8');
  for(const id of ['about','features','schema','demo','install','use-cases','ecosystem','faq'])assert.ok(html.includes(`id="${id}"`),id);
});
test('package scope is explicit and verification does not imply real-world truth',async()=>{
  const packages=await readFile(join(defaultOutput,'packages/index.html'),'utf8');
  assert.match(packages,/outside the root npm workspace scripts/);assert.match(packages,/v1 import paths/);
  for(const p of ['openlogs-sdk','openlogs-cli','openlogs-test','openlogs-nestjs'])assert.match(packages,new RegExp(p));
  const verify=await readFile(join(defaultOutput,'verification/index.html'),'utf8');
  assert.match(verify,/Unsigned records can satisfy structural checks/);assert.match(verify,/does not independently validate/);
  assert.match(verify,/require-actor-binding/);
});
test('repository-relative README links resolve to source rather than absent website files',()=>{
  assert.equal(sourceLinks('[SDK](./openlogs-sdk)'), '[SDK](https://github.com/nextera-one/openlogs/blob/main/openlogs-sdk)');
  assert.equal(sourceLinks('[Types](./src/index.ts)','openlogs-sdk'),'[Types](https://github.com/nextera-one/openlogs/blob/main/openlogs-sdk/src/index.ts)');
  assert.equal(sourceLinks('[anchor](#api)'),'[anchor](#api)');
});
test('sitemap lists only built pages and correct canonical host',async()=>{
  const sitemap=await readFile(join(defaultOutput,'sitemap.xml'),'utf8');
  const urls=[...sitemap.matchAll(/<loc>(.*?)<\/loc>/g)].map(m=>m[1]);
  assert.deepEqual(urls,pagePaths.map(path=>'https://openlogs.openat.nextera.one'+path));
  for(const url of urls)await stat(join(defaultOutput,new URL(url).pathname,'index.html'));
  assert.match(await readFile(join(defaultOutput,'robots.txt'),'utf8'),/https:\/\/openlogs.openat.nextera.one\/sitemap.xml/);
});
test('license bytes are preserved and unsafe output targets rejected',async()=>{
  assert.equal(await readFile(join(defaultOutput,'LICENSE'),'utf8'),await readFile(join(root,'LICENSE'),'utf8'));
  await assert.rejects(build(join(root,'openlogs-sdk/dist')),/Website output must be build\/website/);
});

function withoutAppearance(html){
 assert.match(html,/data-theme="light"/);assert.match(html,/data-reading="false"/);
 assert.equal((html.match(/data-openat-theme(?=\s|>)/g)||[]).length,1);
 assert.equal((html.match(/data-openat-reading(?=\s|>)/g)||[]).length,1);
 assert.equal((html.match(/data-openat-js-notice/g)||[]).length,1);
 assert.match(html,/<body\b[^>]*>\s*<div class="openat-js-note" data-openat-js-notice role="note">/);
 assert.ok(html.includes('<span aria-hidden="true">⚠️</span>'));
 return html.replace(/<script data-openat-reading-script src="\/(?:adapters\/)?openat-reading\.js\?v=[a-f0-9]{12}"><\/script>/g,'');
}
