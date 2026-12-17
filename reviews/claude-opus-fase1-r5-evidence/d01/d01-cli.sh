#!/usr/bin/env bash
# D-01: node CLI diff matrix. usage: run.sh <repo> <outdir>
repo=$1; o=$2; mkdir -p "$o"
mk(){ mkdir -p "$o/$1"; echo '{"name":"control","version":"0.1.0","type":"module"}' > "$o/$1/package.json"; echo 'export const value=1;' > "$o/$1/main.mjs"; }
add(){ mkdir -p "$o/$1/$2"; echo 'export const a=0;' > "$o/$1/$2/secret-name.js"; }
mk base; mk root-nm; add root-nm node_modules/lib; mk nested-nm; add nested-nm src/node_modules/lib; mk nested-git; add nested-git src/.git; mk dist; add dist dist; mk nested-dist; add nested-dist src/build
mk deep-nm; add deep-nm packages/a/node_modules/x; mk cov; add cov coverage; mk cache; add cache src/.next; mk userex; add userex legacy
for p in base root-nm nested-nm nested-git dist nested-dist deep-nm cov cache; do node "$repo/packages/cli/index.js" scan "$o/$p" > "$o/$p.json" 2>/dev/null; done
node "$repo/packages/cli/index.js" scan "$o/userex" --exclude legacy > "$o/userex.json" 2>/dev/null
for p in base root-nm nested-nm nested-git dist nested-dist deep-nm cov cache userex; do
 node "$repo/packages/cli/index.js" check "$o/$p" $([ $p = userex ] && echo --exclude legacy) --policy "$repo/policies/example.json" --strict >/dev/null 2>&1; c=$?
 f=$(node "$repo/packages/cli/index.js" diff "$o/base.json" "$o/$p.json" 2>/dev/null); a=$?
 g=$(node "$repo/packages/cli/index.js" diff "$o/$p.json" "$o/base.json" 2>/dev/null); b=$?
 s=$(node "$repo/packages/cli/index.js" diff "$o/$p.json" "$o/$p.json" 2>/dev/null); e=$?
 ex=$(node -e "const r=JSON.parse(require('fs').readFileSync(process.argv[1]));console.log((r.scopeExclusions||[]).map(x=>x.reason+':'+x.path).join('|')||'-')" "$o/$p.json")
 leak=$(echo "$f$g" | grep -c "secret-name\|node_modules\|legacy")
 echo "$p check=$c diff(base,x)=$a diff(x,base)=$b diff(x,x)=$e excl=$ex leak=$leak warn=$(echo "$f" | node -e "let t='';process.stdin.on('data',c=>t+=c).on('end',()=>console.log(JSON.stringify(JSON.parse(t).warnings)))")"
done
