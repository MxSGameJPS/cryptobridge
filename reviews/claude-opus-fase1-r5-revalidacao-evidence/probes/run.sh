#!/usr/bin/env bash
# usage: run.sh <repo> <policy> <dir...> -> "fixture strict/investigative reasons ops"
repo=$1; pol=$2; shift 2
for d in "$@"; do
 s=$(node "$repo/packages/cli/index.js" check "$d" --policy "$pol" --strict 2>/dev/null); a=$?
 node "$repo/packages/cli/index.js" check "$d" --policy "$pol" --investigative >/dev/null 2>&1; b=$?
 echo "$(basename $(dirname $d))/$(basename $d) $a/$b $(echo "$s" | node -e "let t='';process.stdin.on('data',c=>t+=c).on('end',()=>{try{const r=JSON.parse(t);console.log(r.semanticSkipped.map(x=>x.reason).join(',')||'-','ops='+r.operations.map(o=>o.method+':'+o.algorithm).join(','),'lex='+r.check.lexicalOnlyFindings)}catch{console.log('no-json')}})")"
done
