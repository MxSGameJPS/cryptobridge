set -e
echo "node $(node -v) npm $(npm -v) $(uname -sr) uid=$(id -u)"
export HOME=/tmp/h npm_config_cache=/tmp/h/c npm_config_update_notifier=false; mkdir -p $HOME
cd /tmp
for u in 022 077 027 000; do ( umask $u; mkdir s$u; tar --no-same-permissions -xf /in/src.tar -C s$u ); echo "umask $u: $(stat -c %a s$u/index.js) $(stat -c %a s$u/packages)"; done
mkdir sx; tar -xf /in/src.tar -C sx; chmod -R a+rwx sx; echo "chmod 777: $(stat -c %a sx/index.js)"
for s in s022 s077 s027 s000 sx; do (umask 077; bash s022/scripts/preview-pack.sh /tmp/$s /tmp/st-$s /tmp/out-$s >/dev/null 2>/tmp/err-$s) || cat /tmp/err-$s; (cd out-$s && sha256sum *.tgz | sed "s/^/$s /"); done
for s in s077 s027 s000 sx; do for a in out-s022/*.tgz; do cmp $a out-$s/$(basename $a) && echo "cmp $s $(basename $a) equal"; done; done
echo "negative control: npm pack direto, sem a receita"
for s in s022 s077 sx; do mkdir raw-$s; (cd $s && npm pack --ignore-scripts --pack-destination /tmp/raw-$s >/dev/null 2>&1); (cd raw-$s && sha256sum *.tgz | sed "s/^/raw $s /"); done
echo "negative: private=false / publishConfig"
cp -R s022 neg; node -e 'const f="/tmp/neg/package.json";const p=JSON.parse(require("fs").readFileSync(f));p.private=false;require("fs").writeFileSync(f,JSON.stringify(p))'
set +e; bash s022/scripts/preview-pack.sh /tmp/neg /tmp/st-neg /tmp/out-neg >/dev/null 2>&1; echo "private=false exit $? archives=$(ls out-neg/*.tgz 2>/dev/null | wc -l)"
bash s022/scripts/preview-pack.sh /tmp/s022 /tmp/st-s022 /tmp/out-z >/dev/null 2>&1; echo "stage existente exit $?"
mkdir sm; tar -xf /in/src.tar -C sm; chmod -R 0700 sm; chmod 0777 sm/packages/core/*.js; bash s022/scripts/preview-pack.sh /tmp/sm /tmp/st-sm /tmp/out-sm >/dev/null 2>&1; (cd out-sm && sha256sum *.tgz | sed "s/^/misto0700+0777 /")
tar -tvzf out-sx/cryptobridge-research-0.1.0.tgz | awk '{print $1}' | sort | uniq -c
tar -tvzf out-sx/cryptobridge-research-0.1.0.tgz | grep '^-rwx'
