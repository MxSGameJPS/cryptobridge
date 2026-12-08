import { resolve, join } from 'node:path';
import { pathToFileURL } from 'node:url';
const root=resolve(process.argv[2]);
const moduleAt=(name)=>import(pathToFileURL(join(root,'packages',name)));
const {createBridge}=await moduleAt('bridge/index.js');
const {nodeProvider}=await moduleAt('providers/node.js');
const {capabilities}=await moduleAt('providers/index.js');
const results=[];
for (const suite of nodeProvider.suites) {
  const bridge=createBridge({allowedSuites:[suite.id]});
  let shared, received;
  try {
    const pair=bridge.generate(suite.id);
    let match;
    if (suite.purpose==='signature') {
      const message=Buffer.from('fixture publica');
      const sig=bridge.sign(suite.id,pair.privateKey,message);
      match=bridge.verify(suite.id,pair.publicKey,message,sig);
    } else {
      const encapsulated=bridge.encapsulate(suite.id,pair.publicKey);
      shared=encapsulated.sharedKey;
      received=bridge.decapsulate(suite.id,pair.privateKey,encapsulated.ciphertext);
      match=received.equals(shared);
    }
    results.push({id:suite.id,anunciada:true,operacional:match});
  } catch (err) {
    results.push({id:suite.id,anunciada:true,operacional:false,erro:err.code??err.name});
  } finally {
    shared?.fill(0);
    received?.fill(0);
  }
}
console.log(JSON.stringify({node:process.version,openssl:process.versions.openssl,
  camposCapabilities:Object.keys(capabilities()),results},null,2));

