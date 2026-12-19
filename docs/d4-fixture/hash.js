const fs=require('fs'),crypto=require('crypto');
function canon(v){if(Array.isArray(v))return '['+v.map(canon).join(',')+']';if(v&&typeof v==='object')return '{'+Object.keys(v).sort().map(k=>JSON.stringify(k)+':'+canon(v[k])).join(',')+'}';return JSON.stringify(v);}
const obj=JSON.parse(fs.readFileSync(__dirname+'/fixture.json','utf8'));
const s=canon(obj); console.log(crypto.createHash('sha256').update(s).digest('hex')); console.log(s);
